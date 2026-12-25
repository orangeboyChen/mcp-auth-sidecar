package main

import (
	"encoding/base64"
	"errors"
	"net"
	"net/mail"
	"net/netip"
	"net/url"
	"path"
	"strconv"
	"strings"
	"time"
	"unicode"

	"golang.org/x/crypto/bcrypt"
)

const scope = "mcp:access"

type config struct {
	listen, database, issuer, resource, username string
	issuerURL, resourceURL, upstream             *url.URL
	password                                     []byte
	staticDigest                                 []byte
	grantStatusDigest                            []byte
	upstreamAPIKey                               string
	eventKey                                     []byte
	eventHost                                    string
	eventTrusted                                 []netip.Prefix
	approvalFields                               []string
	approvalPreviewTools                         []string
	sharedDatabase                               bool
	refresh                                      refreshPolicy
	maxBody                                      int64
	dcr                                          bool
	trusted                                      []netip.Prefix
	oidcIssuer, oidcID, oidcSecret               string
	oidcSubjects, oidcEmails                     map[string]bool
}

type refreshPolicy struct {
	idle, maximum time.Duration
	sliding       bool
}

func loadConfig(get func(string) string) (config, error) {
	value := func(key, fallback string) string {
		if s := get(key); s != "" {
			return s
		}
		return fallback
	}
	cfg := config{
		listen: value("LISTEN_ADDR", ":8080"), database: get("DATABASE_URL"),
		issuer: get("ISSUER_URL"), resource: get("RESOURCE_URL"),
		username: value("ADMIN_USERNAME", "admin"), password: []byte(get("ADMIN_PASSWORD_HASH")),
		oidcIssuer: get("OIDC_ISSUER_URL"), oidcID: get("OIDC_CLIENT_ID"), oidcSecret: get("OIDC_CLIENT_SECRET"),
		oidcSubjects: map[string]bool{}, oidcEmails: map[string]bool{},
	}
	if cfg.database == "" {
		return cfg, errors.New("DATABASE_URL is required")
	}
	var err error
	if cfg.issuerURL, err = serviceURL(cfg.issuer, true); err != nil || strings.HasSuffix(cfg.issuer, "/") {
		return cfg, errors.New("ISSUER_URL must be a canonical HTTPS URL without a trailing slash")
	}
	if cfg.resourceURL, err = serviceURL(cfg.resource, true); err != nil {
		return cfg, errors.New("RESOURCE_URL must be a canonical HTTPS URL")
	}
	if cfg.upstream, err = serviceURL(value("UPSTREAM_URL", "http://127.0.0.1:3000/mcp"), false); err != nil {
		return cfg, errors.New("UPSTREAM_URL must be a canonical HTTP or HTTPS URL")
	}
	// Local credentials are an explicit legacy opt-in, not a requirement
	// when an external OAuth identity provider is configured.
	if len(cfg.password) > 0 {
		if cost, err := bcrypt.Cost(cfg.password); err != nil || cost < 12 || cost > 16 || !bcryptHash.Match(cfg.password) {
			return cfg, errors.New("ADMIN_PASSWORD_HASH must be a bcrypt hash with cost 12 through 16")
		}
		if len(cfg.username) > 128 || strings.ContainsFunc(cfg.username, unicode.IsControl) {
			return cfg, errors.New("ADMIN_USERNAME is invalid")
		}
	}
	if token := get("STATIC_BEARER_TOKEN"); token != "" {
		if len(token) < 32 || len(token) > 512 || !bearerToken.MatchString(token) {
			return cfg, errors.New("STATIC_BEARER_TOKEN must contain 32 through 512 Bearer token characters")
		}
		cfg.staticDigest = digestBytes(token)
	}
	if token := get("UPSTREAM_GRANT_STATUS_TOKEN"); token != "" {
		if len(token) < 32 || len(token) > 512 || !bearerToken.MatchString(token) || equalSecret(token, get("STATIC_BEARER_TOKEN")) {
			return cfg, errors.New("UPSTREAM_GRANT_STATUS_TOKEN must be an independent Bearer credential of 32 through 512 characters")
		}
		cfg.grantStatusDigest = digestBytes(token)
	}
	if token := get("UPSTREAM_API_KEY"); token != "" {
		if len(token) > 512 || !bearerToken.MatchString(token) || equalSecret(token, get("STATIC_BEARER_TOKEN")) {
			return cfg, errors.New("UPSTREAM_API_KEY must be a separate Bearer credential of up to 512 characters")
		}
		if cfg.upstream.Scheme != "https" && !net.ParseIP(cfg.upstream.Hostname()).IsLoopback() {
			return cfg, errors.New("UPSTREAM_API_KEY requires an HTTPS or loopback HTTP upstream")
		}
		if len(cfg.grantStatusDigest) > 0 {
			return cfg, errors.New("UPSTREAM_API_KEY cannot be combined with upstream grant headers")
		}
		cfg.upstreamAPIKey = token
	}
	if key, host := get("EVENTS_ENCRYPTION_KEY"), get("EVENTS_CALLBACK_HOST"); key != "" || host != "" {
		decoded, err := base64.StdEncoding.Strict().DecodeString(key)
		if err != nil || len(decoded) != 32 || !validDNSName(host) || cfg.upstreamAPIKey == "" {
			return cfg, errors.New("event forwarding requires EVENTS_ENCRYPTION_KEY, an exact EVENTS_CALLBACK_HOST and UPSTREAM_API_KEY")
		}
		cfg.eventKey, cfg.eventHost = decoded, host
	}
	if raw := get("UPSTREAM_APPROVAL_ID_FIELDS"); raw != "" {
		for field := range strings.SplitSeq(raw, ",") {
			if cfg.upstreamAPIKey == "" || len(field) > 64 || !fieldName.MatchString(field) {
				return cfg, errors.New("UPSTREAM_APPROVAL_ID_FIELDS requires an upstream key and comma-separated JSON field names")
			}
			cfg.approvalFields = append(cfg.approvalFields, field)
		}
	}
	if raw := get("UPSTREAM_APPROVAL_PREVIEW_TOOLS"); raw != "" {
		for pattern := range strings.SplitSeq(raw, ",") {
			if !toolName.MatchString(strings.TrimSuffix(pattern, "*")) || len(pattern) > 128 {
				return cfg, errors.New("UPSTREAM_APPROVAL_PREVIEW_TOOLS must be comma-separated tool names or tool name prefixes ending in *")
			}
			cfg.approvalPreviewTools = append(cfg.approvalPreviewTools, pattern)
		}
	}
	if (len(cfg.approvalFields) > 0) != (len(cfg.approvalPreviewTools) > 0) {
		return cfg, errors.New("configure approval ID fields and preview tools together")
	}
	cfg.sharedDatabase, err = strconv.ParseBool(value("DATABASE_SHARED", "false"))
	if err != nil {
		return cfg, errors.New("DATABASE_SHARED must be a boolean")
	}
	cfg.refresh.idle, err = time.ParseDuration(value("REFRESH_TOKEN_TTL", "720h"))
	if err != nil || cfg.refresh.idle < time.Second {
		return cfg, errors.New("REFRESH_TOKEN_TTL must be a duration of at least one second")
	}
	cfg.refresh.sliding, err = strconv.ParseBool(value("REFRESH_TOKEN_SLIDING", "false"))
	if err != nil {
		return cfg, errors.New("REFRESH_TOKEN_SLIDING must be a boolean")
	}
	cfg.refresh.maximum, err = time.ParseDuration(value("REFRESH_TOKEN_MAX_LIFETIME", "4320h"))
	if err != nil || cfg.refresh.maximum < time.Second || (cfg.refresh.sliding && cfg.refresh.maximum < cfg.refresh.idle) {
		return cfg, errors.New("REFRESH_TOKEN_MAX_LIFETIME must be a positive duration at least as long as REFRESH_TOKEN_TTL when sliding is enabled")
	}
	cfg.maxBody, err = strconv.ParseInt(value("MAX_REQUEST_BYTES", "8388608"), 10, 64)
	if err != nil || cfg.maxBody < 1 || cfg.maxBody > 64<<20 {
		return cfg, errors.New("MAX_REQUEST_BYTES must be between 1 and 67108864")
	}
	cfg.dcr, err = strconv.ParseBool(value("ENABLE_DCR", "true"))
	if err != nil {
		return cfg, errors.New("ENABLE_DCR must be a boolean")
	}
	if cfg.trusted, err = trustedCIDRs("CIMD_TRUSTED_CIDRS", get("CIMD_TRUSTED_CIDRS")); err != nil {
		return cfg, err
	}
	if cfg.eventTrusted, err = trustedCIDRs("EVENTS_TRUSTED_CIDRS", get("EVENTS_TRUSTED_CIDRS")); err != nil {
		return cfg, err
	}
	if raw := get("OIDC_ALLOWED_SUBJECTS"); raw != "" {
		for s := range strings.SplitSeq(raw, ",") {
			subject := strings.TrimSpace(s)
			if subject == "" || len(subject) > 255 || strings.ContainsFunc(subject, unicode.IsControl) {
				return cfg, errors.New("OIDC_ALLOWED_SUBJECTS contains an invalid subject")
			}
			cfg.oidcSubjects[subject] = true
		}
	}
	if raw := get("OIDC_ALLOWED_EMAILS"); raw != "" {
		for s := range strings.SplitSeq(raw, ",") {
			email := strings.TrimSpace(s)
			address, err := mail.ParseAddress(email)
			if err != nil || address.Address != email || address.Name != "" || len(email) > 254 || strings.ContainsFunc(email, unicode.IsControl) {
				return cfg, errors.New("OIDC_ALLOWED_EMAILS contains an invalid email")
			}
			cfg.oidcEmails[email] = true
		}
	}
	allowed := len(cfg.oidcSubjects) + len(cfg.oidcEmails)
	if cfg.oidcIssuer != "" || cfg.oidcID != "" || cfg.oidcSecret != "" || allowed > 0 {
		if _, err := serviceURL(cfg.oidcIssuer, true); err != nil || cfg.oidcID == "" || cfg.oidcSecret == "" || allowed == 0 {
			return cfg, errors.New("OIDC requires an HTTPS issuer, a client ID and secret, and allowed subjects or verified emails")
		}
	}
	if len(cfg.password) == 0 && cfg.oidcIssuer == "" {
		return cfg, errors.New("configure an OAuth identity provider or explicitly enable local login")
	}
	routes := []string{"/healthz", "/readyz", metadataPath(cfg.resourceURL), "/.well-known/oauth-authorization-server" + cfg.issuerURL.Path}
	if len(cfg.grantStatusDigest) > 0 {
		routes = append(routes, grantStatusPath)
	}
	for _, endpoint := range []string{"/authorize", "/token", "/register", "/revoke", "/login", "/oidc/start", "/oidc/callback"} {
		routes = append(routes, cfg.issuerURL.Path+endpoint)
	}
	if len(cfg.eventKey) > 0 && strings.HasPrefix(resourcePath(cfg.resourceURL), webhookPath) {
		return cfg, errors.New("RESOURCE_URL overlaps the event callback route")
	}
	seen := map[string]bool{resourcePath(cfg.resourceURL): true}
	for _, route := range routes {
		if seen[route] || (len(cfg.eventKey) > 0 && strings.HasPrefix(route, webhookPath)) {
			return cfg, errors.New("configured URLs produce overlapping sidecar endpoints")
		}
		seen[route] = true
	}

	return cfg, nil
}

func trustedCIDRs(name, raw string) ([]netip.Prefix, error) {
	var ranges []netip.Prefix
	if raw == "" {
		return ranges, nil
	}
	for value := range strings.SplitSeq(raw, ",") {
		prefix, err := netip.ParsePrefix(strings.TrimSpace(value))
		if err != nil || prefix.Bits() == 0 || prefix.Addr().Is4In6() {
			return nil, errors.New(name + " must contain IPv4 or IPv6 CIDRs")
		}
		ranges = append(ranges, prefix.Masked())
	}
	return ranges, nil
}

func serviceURL(raw string, httpsOnly bool) (*url.URL, error) {
	u, err := url.Parse(raw)
	if err != nil || raw != u.String() || u.Hostname() == "" || u.User != nil || u.EscapedPath() != u.Path ||
		u.RawQuery != "" || u.ForceQuery || strings.ContainsAny(raw, "#%\\") ||
		(u.Scheme != "https" && (httpsOnly || u.Scheme != "http")) ||
		(httpsOnly && u.Host != strings.ToLower(u.Host)) || strings.HasSuffix(u.Host, ":") {
		return nil, errors.New("invalid service URL")
	}
	if p := strings.TrimSuffix(u.Path, "/"); p != "" && (p == "/" || path.Clean(p) != p) {
		return nil, errors.New("invalid service URL path")
	}
	if port := u.Port(); port != "" {
		n, err := strconv.ParseUint(port, 10, 16)
		if err != nil || n == 0 || strconv.FormatUint(n, 10) != port {
			return nil, errors.New("invalid service URL port")
		}
	}
	return u, nil
}

func resourcePath(u *url.URL) string {
	if u.Path == "" {
		return "/"
	}
	return u.Path
}

func metadataPath(u *url.URL) string {
	const prefix = "/.well-known/oauth-protected-resource"
	if u.Path == "/" {
		return prefix
	}
	return prefix + u.Path
}
