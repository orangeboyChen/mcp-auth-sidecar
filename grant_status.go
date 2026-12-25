package main

import (
	"context"
	"crypto/subtle"
	"encoding/json"
	"io"
	"net/http"
	"net/url"
	"time"
)

const (
	grantStatusPath = "/_sidecar/grant-status"
	principalHeader = "Mcp-Auth-Principal"
	grantHeader     = "Mcp-Auth-Grant-Id"
	upstreamHeader  = "Mcp-Auth-Upstream-Token"
	apiKeyHeader    = "Mcp-Api-Key"
)

type upstreamIdentity struct {
	principal string
	grantID   string
	apiKey    string
	authToken string
	challenge string
}

type identityContextKey struct{}

func (s *server) grantStatus(w http.ResponseWriter, r *http.Request) {
	token := bearer(r)
	if token == "" || subtle.ConstantTimeCompare(digestBytes(token), s.cfg.grantStatusDigest) != 1 {
		w.Header().Set("WWW-Authenticate", `Bearer realm="grant-status"`)
		oauthError(w, http.StatusUnauthorized, "invalid_token")
		return
	}

	var query struct {
		GrantID string `json:"grant_id"`
	}
	body, err := io.ReadAll(http.MaxBytesReader(w, r.Body, 1024))
	if err != nil || json.Unmarshal(body, &query) != nil || !opaqueValue.MatchString(query.GrantID) {
		oauthError(w, http.StatusBadRequest, "invalid_request")
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 2*time.Second)
	defer cancel()
	family, err := s.db.activeGrant(ctx, query.GrantID, s.cfg.issuer, s.cfg.resource)
	if err != nil {
		unavailable(w)
		return
	}
	status := struct {
		Active    bool       `json:"active"`
		Principal string     `json:"principal,omitempty"`
		ExpiresAt *time.Time `json:"expires_at,omitempty"`
	}{}
	if family.ID != "" {
		expires := family.ExpiresAt.UTC()
		status.Active, status.Principal, status.ExpiresAt = true, url.PathEscape(family.Subject), &expires
	}
	writeJSON(w, http.StatusOK, status)
}
