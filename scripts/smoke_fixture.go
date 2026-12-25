//go:build ignore

package main

import (
	"crypto"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/tls"
	"encoding/base64"
	"encoding/json"
	"log"
	"net/http"
	"os"
	"strings"
	"time"
)

const (
	issuer   = "https://127.0.0.1:3443"
	clientID = "synthetic-smoke-client"
)

func writeJSON(w http.ResponseWriter, data any) {
	w.Header().Set("Content-Type", "application/json")
	if err := json.NewEncoder(w).Encode(data); err != nil {
		log.Print("failed to send fixture response")
	}
}

func oidcFixture(key *rsa.PrivateKey) http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /.well-known/openid-configuration", func(w http.ResponseWriter, _ *http.Request) {
		writeJSON(w, map[string]any{
			"issuer": issuer, "authorization_endpoint": issuer + "/authorize",
			"token_endpoint": issuer + "/token", "jwks_uri": issuer + "/keys",
			"id_token_signing_alg_values_supported": []string{"RS256"},
			"code_challenge_methods_supported":      []string{"S256"},
			"token_endpoint_auth_methods_supported": []string{"client_secret_basic"},
		})
	})
	mux.HandleFunc("GET /keys", func(w http.ResponseWriter, _ *http.Request) {
		writeJSON(w, map[string]any{"keys": []map[string]string{{
			"kty": "RSA", "kid": "smoke", "alg": "RS256", "use": "sig",
			"n": base64.RawURLEncoding.EncodeToString(key.N.Bytes()), "e": "AQAB",
		}}})
	})
	mux.HandleFunc("POST /token", func(w http.ResponseWriter, r *http.Request) {
		user, secret, ok := r.BasicAuth()
		nonce, challenge, split := strings.Cut(r.FormValue("code"), ".")
		proof := sha256.Sum256([]byte(r.FormValue("code_verifier")))
		if !ok || user != clientID || secret != os.Getenv("OIDC_CLIENT_SECRET") ||
			!split || nonce == "" || challenge != base64.RawURLEncoding.EncodeToString(proof[:]) ||
			r.FormValue("redirect_uri") != "https://smoke.example.test/auth/oidc/callback" {
			http.Error(w, "invalid fixture exchange", http.StatusBadRequest)
			return
		}
		now := time.Now()
		claims, err := json.Marshal(map[string]any{
			"iss": issuer, "aud": clientID, "sub": "smoke-subject",
			"iat": now.Unix(), "exp": now.Add(time.Minute).Unix(), "nonce": nonce,
		})
		if err != nil {
			http.Error(w, "could not encode fixture claims", http.StatusInternalServerError)
			return
		}
		raw := base64.RawURLEncoding
		signingInput := raw.EncodeToString([]byte(`{"alg":"RS256","kid":"smoke"}`)) + "." + raw.EncodeToString(claims)
		digest := sha256.Sum256([]byte(signingInput))
		signature, err := rsa.SignPKCS1v15(rand.Reader, key, crypto.SHA256, digest[:])
		if err != nil {
			http.Error(w, "could not sign fixture token", http.StatusInternalServerError)
			return
		}
		writeJSON(w, map[string]string{
			"access_token": "synthetic-provider-token", "token_type": "Bearer",
			"id_token": signingInput + "." + raw.EncodeToString(signature),
		})
	})
	return mux
}

func main() {
	tlsPair, err := tls.LoadX509KeyPair("/fixture/cert.pem", "/fixture/key.pem")
	if err != nil {
		log.Fatal(err)
	}
	key, ok := tlsPair.PrivateKey.(*rsa.PrivateKey)
	if !ok {
		log.Fatal("fixture requires an RSA certificate")
	}
	provider := &http.Server{Addr: "127.0.0.1:3443", Handler: oidcFixture(key), ReadHeaderTimeout: 2 * time.Second,
		TLSConfig: &tls.Config{Certificates: []tls.Certificate{tlsPair}, MinVersion: tls.VersionTLS12}}
	go func() { log.Fatal(provider.ListenAndServeTLS("", "")) }()

	mux := http.NewServeMux()
	mux.HandleFunc("GET /healthz", func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusNoContent)
	})
	mux.HandleFunc("POST /mcp", func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer "+os.Getenv("UPSTREAM_API_KEY") ||
			r.Header.Get("Cookie") != "" || r.Header.Get("Forwarded") != "" ||
			r.Header.Get("X-Forwarded-For") != "" || r.Header.Get("Mcp-Auth-Principal") != "" ||
			r.Header.Get("Mcp-Protocol-Version") != "2026-07-28" {
			http.Error(w, "unexpected MCP headers", http.StatusBadRequest)
			return
		}
		var rpc struct {
			ID     int
			Method string
		}
		if err := json.NewDecoder(r.Body).Decode(&rpc); err != nil || rpc.Method != "tools/call" {
			http.Error(w, "unexpected MCP request", http.StatusBadRequest)
			return
		}
		w.Header().Set("Mcp-Session-Id", "smoke-session")
		writeJSON(w, map[string]any{"jsonrpc": "2.0", "id": rpc.ID, "result": map[string]bool{"ok": true}})
	})
	upstream := &http.Server{Addr: "127.0.0.1:3000", Handler: mux, ReadHeaderTimeout: 2 * time.Second}
	log.Fatal(upstream.ListenAndServe())
}
