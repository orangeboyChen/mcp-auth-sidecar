package main

import (
	"context"
	"encoding/base64"
	"errors"
	"io"
	"mime"
	"net/http"
	"net/url"
	"strings"
)

func (s *server) boundResource(raw string) bool {
	u, err := url.Parse(raw)
	if err != nil || u.User != nil || u.Opaque != "" || strings.Contains(raw, "#") {
		return false
	}
	u.Scheme, u.Host = strings.ToLower(u.Scheme), strings.ToLower(u.Host)
	return u.String() == s.cfg.resource
}

func (s *server) register(w http.ResponseWriter, r *http.Request) {
	media, _, err := mime.ParseMediaType(r.Header.Get("Content-Type"))
	if err != nil || media != "application/json" {
		oauthError(w, http.StatusBadRequest, "invalid_client_metadata")
		return
	}
	if !s.throttle(w, r, "register", 30, 240) {
		return
	}
	body, err := io.ReadAll(http.MaxBytesReader(w, r.Body, documentLimit))
	if err != nil {
		oauthError(w, http.StatusBadRequest, "invalid_client_metadata")
		return
	}
	c, err := decodeClient(body, "")
	if err != nil {
		oauthError(w, http.StatusBadRequest, "invalid_client_metadata")
		return
	}
	c.id = randomValue()
	if c.name == "" {
		c.name = "Registered MCP client"
	}
	response := map[string]any{
		"client_id": c.id, "client_name": c.name, "token_endpoint_auth_method": c.method,
		"redirect_uris": c.redirects, "grant_types": grantTypes(c.refresh), "response_types": []string{"code"}, "scope": scope,
	}
	if c.method != "none" {
		secret := randomValue()
		c.secretHash = digest(secret)
		response["client_secret"], response["client_secret_expires_at"] = secret, 0
	}
	if err := s.db.putClient(r.Context(), c); err != nil {
		unavailable(w)
		return
	}
	writeJSON(w, http.StatusCreated, response)
}

func (s *server) authorize(w http.ResponseWriter, r *http.Request) {
	q, err := url.ParseQuery(r.URL.RawQuery)
	state := q.Get("state")
	if err != nil || !oneEach(q) || (q.Has("state") && !validState(state)) {
		oauthError(w, http.StatusBadRequest, "invalid_request")
		return
	}
	if q.Get("response_type") != "code" {
		oauthError(w, http.StatusBadRequest, "unsupported_response_type")
		return
	}
	if !s.boundResource(q.Get("resource")) {
		oauthError(w, http.StatusBadRequest, "invalid_target")
		return
	}
	if value := q.Get("scope"); value != "" && value != scope {
		oauthError(w, http.StatusBadRequest, "invalid_scope")
		return
	}
	proof := q.Get("code_challenge")
	if _, err := base64.RawURLEncoding.Strict().DecodeString(proof); err != nil || !opaqueValue.MatchString(proof) || q.Get("code_challenge_method") != "S256" {
		oauthError(w, http.StatusBadRequest, "invalid_request")
		return
	}
	redirect := q.Get("redirect_uri")
	if q.Has("redirect_uri") {
		if _, ok := redirectURL(redirect); !ok {
			oauthError(w, http.StatusBadRequest, "invalid_request")
			return
		}
	}
	id := q.Get("client_id")
	if !opaqueValue.MatchString(id) && !validCIMD(id) {
		oauthError(w, http.StatusBadRequest, "invalid_client")
		return
	}
	if !s.throttle(w, r, "authorize", 60, 300) {
		return
	}
	var c client
	if opaqueValue.MatchString(id) {
		c, err = s.db.client(r.Context(), id)
	} else {
		c, err = s.metadata.discover(r.Context(), s.db, id)
		if err != nil && !errors.Is(r.Context().Err(), context.Canceled) {
			reason := "storage"
			if errors.Is(err, errClient) {
				reason = outboundReason(err)
			}
			s.logger.Printf("CIMD discovery failed reason=%s", reason)
		}
	}
	switch {
	case errors.Is(err, errClient), errors.Is(err, errMissing):
		oauthError(w, http.StatusBadRequest, "invalid_client")
		return
	case err != nil:
		unavailable(w)
		return
	}
	if !q.Has("redirect_uri") && len(c.redirects) == 1 {
		redirect = c.redirects[0]
	}
	if !redirectMatches(c.redirects, redirect) {
		oauthError(w, http.StatusBadRequest, "invalid_request")
		return
	}
	s.beginBrowser(w, r, c, redirect, state, proof)
}

func (s *server) authenticateClient(w http.ResponseWriter, r *http.Request, form url.Values) (string, bool) {
	// A supplied client assertion is an authentication attempt, not a
	// public-client request. Reject it rather than silently ignoring it.
	if form.Has("client_assertion") || form.Has("client_assertion_type") {
		oauthError(w, http.StatusUnauthorized, "invalid_client")
		return "", false
	}
	headers := r.Header.Values("Authorization")
	id, secret := form.Get("client_id"), form.Get("client_secret")
	method := "none"
	if len(headers) != 0 {
		method = "client_secret_basic"
		username, password, ok := r.BasicAuth()
		if !ok || len(headers) != 1 || form.Has("client_secret") {
			oauthError(w, http.StatusBadRequest, "invalid_request")
			return "", false
		}
		basicID, idErr := url.QueryUnescape(username)
		basicSecret, secretErr := url.QueryUnescape(password)
		if idErr != nil || secretErr != nil || (form.Has("client_id") && id != basicID) {
			oauthError(w, http.StatusBadRequest, "invalid_request")
			return "", false
		}
		id, secret = basicID, basicSecret
	} else if form.Has("client_secret") {
		method = "client_secret_post"
	}
	if method == "none" && validCIMD(id) {
		// The grant binds this public client to metadata validated during authorization.
		return id, true
	}
	if opaqueValue.MatchString(id) {
		c, err := s.db.client(r.Context(), id)
		if err == nil && method == c.method && (method == "none" || equalSecret(c.secretHash, digest(secret))) {
			return id, true
		}
		if err != nil && !errors.Is(err, errMissing) {
			unavailable(w)
			return "", false
		}
	}
	if method == "client_secret_basic" {
		w.Header().Set("WWW-Authenticate", `Basic realm="OAuth client"`)
	}
	oauthError(w, http.StatusUnauthorized, "invalid_client")
	return "", false
}

func (s *server) token(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Pragma", "no-cache")
	f, ok := readForm(w, r)
	if !ok {
		return
	}
	id, ok := s.authenticateClient(w, r, f)
	if !ok {
		return
	}
	if !s.boundResource(f.Get("resource")) {
		oauthError(w, http.StatusBadRequest, "invalid_target")
		return
	}
	if value := f.Get("scope"); value != "" && value != scope {
		oauthError(w, http.StatusBadRequest, "invalid_scope")
		return
	}
	var pair tokenPair
	var err error
	switch f.Get("grant_type") {
	case "authorization_code":
		if !opaqueValue.MatchString(f.Get("code")) || !pkceVerifier.MatchString(f.Get("code_verifier")) || (f.Has("redirect_uri") && f.Get("redirect_uri") == "") {
			oauthError(w, http.StatusBadRequest, "invalid_request")
			return
		}
		pair, err = s.db.redeemCode(r.Context(), f.Get("code"), id, s.cfg.issuer, s.cfg.resource,
			f.Get("redirect_uri"), challenge(f.Get("code_verifier")), s.cfg.refresh)
	case "refresh_token":
		if !opaqueValue.MatchString(f.Get("refresh_token")) {
			err = errGrant
			break
		}
		pair, err = s.db.rotate(r.Context(), f.Get("refresh_token"), id, s.cfg.issuer, s.cfg.resource, s.cfg.refresh)
	default:
		oauthError(w, http.StatusBadRequest, "unsupported_grant_type")
		return
	}
	switch {
	case errors.Is(err, errGrant):
		oauthError(w, http.StatusBadRequest, "invalid_grant")
	case err != nil:
		unavailable(w)
	default:
		writeJSON(w, http.StatusOK, pair)
	}
}

func (s *server) revoke(w http.ResponseWriter, r *http.Request) {
	f, ok := readForm(w, r)
	if !ok {
		return
	}
	id, ok := s.authenticateClient(w, r, f)
	if !ok {
		return
	}
	token := f.Get("token")
	if token == "" {
		oauthError(w, http.StatusBadRequest, "invalid_request")
		return
	}
	if opaqueValue.MatchString(token) {
		if err := s.db.revoke(r.Context(), token, id, s.cfg.issuer, s.cfg.resource); err != nil {
			unavailable(w)
			return
		}
	}
	w.WriteHeader(http.StatusOK)
}
