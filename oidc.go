package main

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"crypto/tls"
	"encoding/base64"
	"errors"
	"net"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"time"

	"github.com/coreos/go-oidc/v3/oidc"
	"golang.org/x/oauth2"
)

type oidcTransport struct{ base http.RoundTripper }

func (t oidcTransport) RoundTrip(r *http.Request) (*http.Response, error) {
	if !secureEndpoint(r.URL) {
		return nil, errors.New("OIDC requires HTTPS endpoints")
	}
	resp, err := t.base.RoundTrip(r)
	if err == nil {
		resp.Body = http.MaxBytesReader(nil, resp.Body, 1<<20)
	}
	return resp, err
}

func newOIDCClient() *http.Client {
	return &http.Client{
		Transport: oidcTransport{base: &http.Transport{
			DialContext:         (&net.Dialer{Timeout: 3 * time.Second}).DialContext,
			TLSClientConfig:     &tls.Config{MinVersion: tls.VersionTLS12},
			TLSHandshakeTimeout: 3 * time.Second, MaxResponseHeaderBytes: 64 << 10, IdleConnTimeout: 30 * time.Second,
		}},
		Timeout:       5 * time.Second,
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}
}

func secureEndpoint(u *url.URL) bool {
	return u != nil && u.Scheme == "https" && u.Hostname() != "" && u.User == nil && u.Fragment == "" &&
		!strings.ContainsAny(u.String(), "\\\r\n")
}

func (s *server) provider(ctx context.Context) (*oidc.Provider, oauth2.Config, error) {
	provider, err := oidc.NewProvider(ctx, s.cfg.oidcIssuer)
	if err != nil {
		return nil, oauth2.Config{}, err
	}
	endpoint := provider.Endpoint()
	var metadata struct {
		Keys string   `json:"jwks_uri"`
		PKCE []string `json:"code_challenge_methods_supported"`
	}
	if err := provider.Claims(&metadata); err != nil {
		return nil, oauth2.Config{}, err
	}
	for _, raw := range []string{endpoint.AuthURL, endpoint.TokenURL, metadata.Keys} {
		u, err := url.Parse(raw)
		if err != nil || !secureEndpoint(u) {
			return nil, oauth2.Config{}, errors.New("invalid OIDC provider endpoint")
		}
	}
	if !slices.Contains(metadata.PKCE, "S256") {
		return nil, oauth2.Config{}, errors.New("OIDC provider must advertise S256")
	}
	scopes := []string{oidc.ScopeOpenID}
	if len(s.cfg.oidcEmails) != 0 {
		scopes = append(scopes, "email")
	}
	return provider, oauth2.Config{ClientID: s.cfg.oidcID, ClientSecret: s.cfg.oidcSecret, Endpoint: endpoint,
		RedirectURL: s.cfg.issuer + "/oidc/callback", Scopes: scopes}, nil
}

func oidcProof(kind, browser, state string) string {
	mac := hmac.New(sha256.New, []byte(browser))
	_, _ = mac.Write([]byte(kind + "\n" + state))
	return base64.RawURLEncoding.EncodeToString(mac.Sum(nil))
}

func (s *server) startOIDC(w http.ResponseWriter, r *http.Request) {
	_, session, ok := s.browserForm(w, r)
	if !ok || !s.throttle(w, r, "oidc", 30, 120) {
		return
	}
	ctx := oidc.ClientContext(r.Context(), s.oidcHTTP)
	_, configuration, err := s.provider(ctx)
	if err != nil {
		unavailable(w)
		return
	}
	state := session.id + "." + randomValue()
	if err := s.db.setOIDCState(ctx, session, state); err != nil {
		unavailable(w)
		return
	}
	location := configuration.AuthCodeURL(state, oidc.Nonce(oidcProof("nonce", session.browser, state)),
		oauth2.S256ChallengeOption(oidcProof("verifier", session.browser, state)))
	w.Header().Set("Location", location)
	w.WriteHeader(http.StatusSeeOther)
}

func (s *server) finishOIDC(w http.ResponseWriter, r *http.Request) {
	q, err := url.ParseQuery(r.URL.RawQuery)
	state := q.Get("state")
	id, random, ok := strings.Cut(state, ".")
	if err != nil || !oneEach(q) || !ok || !opaqueValue.MatchString(random) ||
		q.Has("error") || q.Get("code") == "" || !visible(q.Get("code"), 2048) ||
		(q.Has("iss") && q.Get("iss") != s.cfg.oidcIssuer) {
		oauthError(w, http.StatusBadRequest, "invalid_request")
		return
	}
	session, ok := s.findSession(w, r, id)
	if !ok {
		return
	}
	if !equalSecret(session.oidcState, digest(state)) {
		oauthError(w, http.StatusBadRequest, "invalid_request")
		return
	}
	if !s.throttle(w, r, "oidc-callback", 30, 120) {
		return
	}
	ctx := oidc.ClientContext(r.Context(), s.oidcHTTP)
	provider, cfg, err := s.provider(ctx)
	if err != nil {
		unavailable(w)
		return
	}
	tokens, err := cfg.Exchange(ctx, q.Get("code"), oauth2.VerifierOption(oidcProof("verifier", session.browser, state)))
	if err != nil {
		oauthError(w, http.StatusUnauthorized, "access_denied")
		return
	}
	raw, _ := tokens.Extra("id_token").(string)
	claims, err := provider.Verifier(&oidc.Config{ClientID: s.cfg.oidcID}).Verify(ctx, raw)
	if err != nil || claims.Issuer != s.cfg.oidcIssuer || len(claims.Audience) != 1 ||
		!equalSecret(claims.Nonce, oidcProof("nonce", session.browser, state)) || claims.Subject == "" {
		oauthError(w, http.StatusUnauthorized, "access_denied")
		return
	}
	// The verifier checks audience membership. This sidecar trusts only its
	// registered OIDC client and verifies the authorized party when supplied.
	var identity struct {
		AuthorizedParty *string `json:"azp"`
		Email           string  `json:"email"`
		EmailVerified   bool    `json:"email_verified"`
	}
	if err := claims.Claims(&identity); err != nil || (identity.AuthorizedParty != nil && *identity.AuthorizedParty != s.cfg.oidcID) {
		oauthError(w, http.StatusUnauthorized, "access_denied")
		return
	}
	// An email allowlist is opt-in and only trusts an explicitly verified
	// claim in the signed ID token from the configured issuer. Keep the
	// immutable issuer/subject identity for grants, never the email.
	if !s.cfg.oidcSubjects[claims.Subject] && !(identity.EmailVerified && s.cfg.oidcEmails[identity.Email]) {
		oauthError(w, http.StatusUnauthorized, "access_denied")
		return
	}
	s.finishBrowser(w, r, session, "oidc:"+s.cfg.oidcIssuer+"\n"+claims.Subject)
}
