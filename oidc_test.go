package main

import (
	"crypto"
	"crypto/rand"
	"crypto/rsa"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync/atomic"
	"time"

	. "github.com/onsi/ginkgo/v2"
	. "github.com/onsi/gomega"
)

func signedIDToken(key *rsa.PrivateKey, claims map[string]any) string {
	raw, err := json.Marshal(claims)
	Expect(err).NotTo(HaveOccurred())
	signingInput := base64.RawURLEncoding.EncodeToString([]byte(`{"alg":"RS256","kid":"fixture"}`)) + "." + base64.RawURLEncoding.EncodeToString(raw)
	signature, err := rsa.SignPKCS1v15(rand.Reader, key, crypto.SHA256, digestBytes(signingInput))
	Expect(err).NotTo(HaveOccurred())
	return signingInput + "." + base64.RawURLEncoding.EncodeToString(signature)
}

var _ = Describe("OIDC login", func() {
	It("validates discovery, PKCE, callback state, nonce, signature and subject", func(ctx SpecContext) {
		db := integrationDB(ctx)
		cfg := fixtureConfig("")
		key, err := rsa.GenerateKey(rand.Reader, 2048)
		Expect(err).NotTo(HaveOccurred())
		var authQuery atomic.Pointer[url.Values]
		var mode atomic.Value
		mode.Store("")
		var issuer string
		provider := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			defer GinkgoRecover()
			w.Header().Set("Content-Type", "application/json")
			switch r.URL.Path {
			case "/.well-known/openid-configuration":
				if mode.Load() == "outage" {
					w.WriteHeader(503)
					return
				}
				base := strings.TrimSuffix(issuer, "/")
				tokenURL := base + "/token"
				if mode.Load() == "insecure" {
					tokenURL = "http://example.test/token"
				}
				methods := []string{"S256"}
				if mode.Load() == "plain" {
					methods = []string{"plain"}
				}
				writeJSON(w, 200, map[string]any{"issuer": issuer, "authorization_endpoint": base + "/authorize", "token_endpoint": tokenURL,
					"jwks_uri": base + "/keys", "id_token_signing_alg_values_supported": []string{"RS256"},
					"code_challenge_methods_supported": methods, "token_endpoint_auth_methods_supported": []string{"client_secret_basic"}})
			case "/token":
				if r.FormValue("code") == "bad-exchange" {
					w.WriteHeader(400)
					return
				}
				q := authQuery.Load()
				Expect(q).NotTo(BeNil())
				user, secret, ok := r.BasicAuth()
				Expect(ok).To(BeTrue())
				Expect(user).To(Equal(cfg.oidcID))
				Expect(secret).To(Equal(cfg.oidcSecret))
				Expect(challenge(r.FormValue("code_verifier"))).To(Equal(q.Get("code_challenge")))
				Expect(r.FormValue("redirect_uri")).To(Equal(fixtureIssuer + "/oidc/callback"))
				now := time.Now()
				claims := map[string]any{"iss": issuer, "sub": "allowed-sub", "aud": cfg.oidcID, "iat": now.Unix(), "exp": now.Add(time.Minute).Unix(), "nonce": q.Get("nonce")}
				switch r.FormValue("code") {
				case "bad-nonce":
					claims["nonce"] = "wrong nonce"
				case "bad-subject":
					claims["sub"] = "unknown-subject"
				case "bad-audience":
					claims["aud"] = "different-client"
				case "additional-audience":
					claims["aud"] = []string{cfg.oidcID, "another-audience"}
					claims["azp"] = cfg.oidcID
				case "bad-authorized-party":
					claims["azp"] = "different-client"
				case "malformed-authorized-party":
					claims["azp"] = 42
				case "good-code":
					claims["azp"] = cfg.oidcID
				case "verified-email", "unverified-email", "missing-email-verification", "different-email", "empty-subject", "malformed-email-verification", "wrong-email-case":
					claims["sub"] = "email-owner-sub"
					claims["email"] = "owner@example.test"
					claims["email_verified"] = true
					switch r.FormValue("code") {
					case "unverified-email":
						claims["email_verified"] = false
					case "missing-email-verification":
						delete(claims, "email_verified")
					case "different-email":
						claims["email"] = "someone@example.test"
					case "empty-subject":
						claims["sub"] = ""
					case "malformed-email-verification":
						claims["email_verified"] = "true"
					case "wrong-email-case":
						claims["email"] = "OWNER@example.test"
					}
				}
				token := signedIDToken(key, claims)
				if r.FormValue("code") == "bad-signature" {
					token = token[:strings.LastIndex(token, ".")+1] + "invalid"
				}
				writeJSON(w, 200, map[string]any{"access_token": "synthetic-provider-token", "token_type": "Bearer", "id_token": token})
			case "/keys":
				writeJSON(w, 200, map[string]any{"keys": []map[string]string{{"kty": "RSA", "kid": "fixture", "alg": "RS256", "use": "sig",
					"n": base64.RawURLEncoding.EncodeToString(key.N.Bytes()), "e": "AQAB"}}})
			default:
				http.NotFound(w, r)
			}
		}))
		DeferCleanup(provider.Close)
		issuer = provider.URL + "/"
		cfg.oidcIssuer, cfg.oidcID, cfg.oidcSecret = issuer, "sidecar-test", "synthetic-client-secret"
		cfg.oidcSubjects = map[string]bool{"allowed-sub": true}
		cfg.oidcEmails = map[string]bool{"owner@example.test": true}
		s := newServer(cfg, db)
		s.oidcHTTP.Transport = oidcTransport{base: provider.Client().Transport}
		ts, h := site(s)
		clientID, _ := registerFixture(h, ts.URL, "none")
		verifier := randomValue()
		session := startLogin(h, ts.URL, authorizeFields(clientID, verifier))
		for _, badMode := range []string{"insecure", "plain", "outage"} {
			mode.Store(badMode)
			response := post(h, ts.URL, "/auth/oidc/start", url.Values{"session": {session}})
			Expect(response.StatusCode).To(Equal(503), badMode)
			Expect(response.Header.Get("Location")).To(BeEmpty())
		}
		mode.Store("")
		response := post(h, ts.URL, "/auth/oidc/start", url.Values{"session": {session}})
		Expect(response.StatusCode).To(Equal(303))
		Expect(response.Header.Get("Referrer-Policy")).To(Equal("no-referrer"))
		location, err := response.Location()
		Expect(err).NotTo(HaveOccurred())
		Expect(location.Host).To(Equal(strings.TrimPrefix(provider.URL, "https://")))
		data := location.Query()
		Expect(data.Get("code_challenge_method")).To(Equal("S256"))
		Expect(data.Get("nonce")).NotTo(BeEmpty())
		Expect(data.Get("response_type")).To(Equal("code"))
		Expect(data.Get("scope")).To(Equal("openid email"))
		authQuery.Store(&data)
		callback := func(code, state, from string) *http.Response {
			q := url.Values{"code": {code}, "state": {state}}
			if from != "" {
				q.Set("iss", from)
			}
			return request(h, "GET", ts.URL+"/auth/oidc/callback?"+q.Encode(), "", "")
		}
		state := data.Get("state")
		Expect(callback("code", session+"."+randomValue(), "").StatusCode).To(Equal(400))
		Expect(callback("code", state, "https://different-provider.test").StatusCode).To(Equal(400))
		for _, code := range []string{"bad-exchange", "bad-nonce", "bad-subject", "bad-audience", "additional-audience",
			"bad-authorized-party", "malformed-authorized-party", "bad-signature"} {
			Expect(callback(code, state, "").StatusCode).To(Equal(401), code)
		}
		response = callback("good-code", state, issuer)
		Expect(response.StatusCode).To(Equal(303))
		target, err := response.Location()
		Expect(err).NotTo(HaveOccurred())
		Expect(target.Query().Get("iss")).To(Equal(fixtureIssuer))
		Expect(target.Query().Get("state")).To(Equal("state with + symbols & characters"))
		code := target.Query().Get("code")
		Expect(code).NotTo(BeEmpty())
		pair := pairFrom(post(h, ts.URL, "/auth/token", exchangeFields(clientID, verifier, code)))
		Expect(pair.Refresh).NotTo(BeEmpty())
		family, err := db.accessGrant(ctx, pair.Access, cfg.issuer, cfg.resource)
		Expect(err).NotTo(HaveOccurred())
		Expect(family.Subject).To(Equal("oidc:" + issuer + "\nallowed-sub"))
		Expect(callback("good-code", state, issuer).StatusCode).To(Equal(400))

		emailVerifier := randomValue()
		emailSession := startLogin(h, ts.URL, authorizeFields(clientID, emailVerifier))
		response = post(h, ts.URL, "/auth/oidc/start", url.Values{"session": {emailSession}})
		Expect(response.StatusCode).To(Equal(303))
		location, err = response.Location()
		Expect(err).NotTo(HaveOccurred())
		emailData := location.Query()
		authQuery.Store(&emailData)
		emailState := emailData.Get("state")
		for _, code := range []string{"unverified-email", "missing-email-verification", "different-email", "empty-subject", "malformed-email-verification", "wrong-email-case"} {
			Expect(callback(code, emailState, issuer).StatusCode).To(Equal(401), code)
		}
		response = callback("verified-email", emailState, issuer)
		Expect(response.StatusCode).To(Equal(303))
		target, err = response.Location()
		Expect(err).NotTo(HaveOccurred())
		emailPair := pairFrom(post(h, ts.URL, "/auth/token", exchangeFields(clientID, emailVerifier, target.Query().Get("code"))))
		family, err = db.accessGrant(ctx, emailPair.Access, cfg.issuer, cfg.resource)
		Expect(err).NotTo(HaveOccurred())
		Expect(family.Subject).To(Equal("oidc:" + issuer + "\nemail-owner-sub"))

		mode.Store("outage")
		fields := authorizeFields(clientID, randomValue())
		page := request(h, "GET", ts.URL+"/auth/authorize?"+fields.Encode(), "", "")
		Expect(page.StatusCode).To(Equal(200))
		content := bodyOf(page)
		Expect(content).To(ContainSubstring("Continue with OAuth provider"))
		Expect(content).NotTo(ContainSubstring(`name="username"`))
		Expect(content).NotTo(ContainSubstring(`name="password"`))
		Expect(page.Header.Get("Content-Security-Policy")).To(ContainSubstring("style-src 'sha256-" + loginStyleHash() + "'"))
		Expect(content).To(ContainSubstring("<style>" + loginCSS + "</style>"))
		remaining := sessionField.FindStringSubmatch(content)[1]
		Expect(post(h, ts.URL, "/auth/login", url.Values{"session": {remaining}}).StatusCode).To(Equal(404))
		Expect(post(h, ts.URL, "/auth/oidc/start", url.Values{"session": {remaining}}).StatusCode).To(Equal(503))

	})

	It("refuses plaintext transport, redirects and oversized OIDC documents", func() {
		fixture := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.URL.Path == "/redirect" {
				http.Redirect(w, r, "https://127.0.0.1/other", 302)
				return
			}
			_, _ = fmt.Fprint(w, strings.Repeat("x", (1<<20)+1))
		}))
		DeferCleanup(fixture.Close)
		h := newOIDCClient()
		h.Transport = oidcTransport{base: fixture.Client().Transport}
		_, err := h.Get("http://127.0.0.1/untrusted")
		Expect(err).To(MatchError(ContainSubstring("requires HTTPS")))
		response, err := h.Get(fixture.URL + "/redirect")
		Expect(err).NotTo(HaveOccurred())
		Expect(response.StatusCode).To(Equal(302))
		response.Body.Close()
		response, err = h.Get(fixture.URL + "/large")
		Expect(err).NotTo(HaveOccurred())
		_, err = io.Copy(io.Discard, response.Body)
		response.Body.Close()
		Expect(err).To(MatchError(ContainSubstring("request body too large")))
	})
})

const (
	fixtureOIDCIssuer = "https://oidc-fixture.example.test"
	fixtureOIDCClient = "synthetic-fixture-client"
)

var fixtureOIDCKey *rsa.PrivateKey

var _ = BeforeSuite(func() {
	var err error
	fixtureOIDCKey, err = rsa.GenerateKey(rand.Reader, 2048)
	Expect(err).NotTo(HaveOccurred())
})

// The general HTTP tests drive the OIDC routes and verify signed fixture
// tokens. The OIDC-focused suite additionally exercises HTTPS and PKCE at
// the provider itself.
func fixtureOIDCResponse(r *http.Request) (*http.Response, error) {
	w := httptest.NewRecorder()
	switch r.URL.Path {
	case "/.well-known/openid-configuration":
		writeJSON(w, 200, map[string]any{
			"issuer": fixtureOIDCIssuer, "authorization_endpoint": fixtureOIDCIssuer + "/authorize",
			"token_endpoint": fixtureOIDCIssuer + "/token", "jwks_uri": fixtureOIDCIssuer + "/keys",
			"id_token_signing_alg_values_supported": []string{"RS256"},
			"code_challenge_methods_supported":      []string{"S256"},
			"token_endpoint_auth_methods_supported": []string{"client_secret_basic"},
		})
	case "/token":
		now := time.Now()
		token := signedIDToken(fixtureOIDCKey, map[string]any{
			"iss": fixtureOIDCIssuer, "sub": "fixture-subject", "aud": fixtureOIDCClient,
			"iat": now.Unix(), "exp": now.Add(time.Minute).Unix(), "nonce": r.FormValue("code"),
		})
		writeJSON(w, 200, map[string]any{"access_token": "fixture-provider-token", "token_type": "Bearer", "id_token": token})
	case "/keys":
		writeJSON(w, 200, map[string]any{"keys": []map[string]string{{
			"kty": "RSA", "kid": "fixture", "alg": "RS256", "use": "sig",
			"n": base64.RawURLEncoding.EncodeToString(fixtureOIDCKey.N.Bytes()), "e": "AQAB",
		}}})
	default:
		http.NotFound(w, r)
	}
	return w.Result(), nil
}
