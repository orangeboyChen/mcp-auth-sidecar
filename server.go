package main

import (
	"bytes"
	"context"
	"crypto/subtle"
	"crypto/tls"
	"encoding/json"
	"errors"
	"io"
	"log"
	"mime"
	"net"
	"net/http"
	"net/http/httputil"
	"net/url"
	"strings"
	"time"
)

type server struct {
	cfg      config
	db       *store
	metadata *metadataClient
	proxy    *httputil.ReverseProxy
	oidcHTTP *http.Client
	logger   *log.Logger
}

func newServer(cfg config, db *store) *server {
	logger := log.Default()
	return &server{cfg: cfg, db: db, logger: logger, proxy: newProxy(cfg.upstream, logger),
		metadata: newMetadataClient(cfg.trusted, net.DefaultResolver), oidcHTTP: newOIDCClient()}
}

func (s *server) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.Header().Set("Referrer-Policy", "no-referrer")
	w.Header().Set("X-Frame-Options", "DENY")
	w.Header().Set("Cache-Control", "no-store")
	if r.URL.EscapedPath() == resourcePath(s.cfg.resourceURL) {
		if method(w, r, "POST, GET, DELETE") {
			s.serveMCP(w, r)
		}
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 15*time.Second)
	defer cancel()
	r = r.WithContext(ctx)
	route := r.URL.EscapedPath()
	issuer := s.cfg.issuerURL.Path
	switch route {
	case "/healthz":
		if method(w, r, "GET") {
			w.WriteHeader(http.StatusNoContent)
		}
	case "/readyz":
		if method(w, r, "GET") && s.databaseReady(w, r) {
			w.WriteHeader(http.StatusNoContent)
		}
	case grantStatusPath:
		if len(s.cfg.grantStatusDigest) == 0 {
			http.NotFound(w, r)
			return
		}
		if method(w, r, "POST") {
			s.grantStatus(w, r)
		}
	case metadataPath(s.cfg.resourceURL):
		if method(w, r, "GET") {
			writeJSON(w, http.StatusOK, map[string]any{"resource": s.cfg.resource, "authorization_servers": []string{s.cfg.issuer},
				"bearer_methods_supported": []string{"header"}, "scopes_supported": []string{scope}})
		}
	case "/.well-known/oauth-authorization-server" + issuer:
		if method(w, r, "GET") {
			s.authorizationMetadata(w)
		}
	case issuer + "/authorize":
		if method(w, r, "GET") {
			s.authorize(w, r)
		}
	case issuer + "/login":
		if method(w, r, "POST") {
			s.login(w, r)
		}
	case issuer + "/oidc/start":
		if s.cfg.oidcIssuer == "" {
			http.NotFound(w, r)
			return
		}
		if method(w, r, "POST") {
			s.startOIDC(w, r)
		}
	case issuer + "/oidc/callback":
		if s.cfg.oidcIssuer == "" {
			http.NotFound(w, r)
			return
		}
		if method(w, r, "GET") {
			s.finishOIDC(w, r)
		}
	case issuer + "/register":
		if !s.cfg.dcr {
			http.NotFound(w, r)
			return
		}
		if method(w, r, "POST") {
			s.register(w, r)
		}
	case issuer + "/token":
		if method(w, r, "POST") {
			s.token(w, r)
		}
	case issuer + "/revoke":
		if method(w, r, "POST") {
			s.revoke(w, r)
		}
	default:
		http.NotFound(w, r)
	}
}

func method(w http.ResponseWriter, r *http.Request, allowed string) bool {
	for m := range strings.SplitSeq(allowed, ", ") {
		if m == r.Method {
			return true
		}
	}
	w.Header().Set("Allow", allowed)
	http.Error(w, "Method not allowed", http.StatusMethodNotAllowed)
	return false
}

func (s *server) databaseReady(w http.ResponseWriter, r *http.Request) bool {
	ctx, cancel := context.WithTimeout(r.Context(), 2*time.Second)
	defer cancel()
	if err := s.db.ready(ctx); err != nil {
		http.Error(w, "Service unavailable", http.StatusServiceUnavailable)
		return false
	}
	return true
}

func writeJSON(w http.ResponseWriter, status int, data any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(data)
}

func oauthError(w http.ResponseWriter, status int, code string) {
	writeJSON(w, status, map[string]string{"error": code})
}

func unavailable(w http.ResponseWriter) {
	oauthError(w, http.StatusServiceUnavailable, "temporarily_unavailable")
}

func oneEach(v url.Values) bool {
	for _, values := range v {
		if len(values) != 1 {
			return false
		}
	}
	return true
}

func readForm(w http.ResponseWriter, r *http.Request) (url.Values, bool) {
	media, _, err := mime.ParseMediaType(r.Header.Get("Content-Type"))
	if err != nil || media != "application/x-www-form-urlencoded" || r.URL.RawQuery != "" {
		oauthError(w, http.StatusBadRequest, "invalid_request")
		return nil, false
	}
	r.Body = http.MaxBytesReader(w, r.Body, 16<<10)
	if err := r.ParseForm(); err != nil || !oneEach(r.PostForm) {
		oauthError(w, http.StatusBadRequest, "invalid_request")
		return nil, false
	}
	return r.PostForm, true
}

func (s *server) throttle(w http.ResponseWriter, r *http.Request, group string, peerLimit, globalLimit int) bool {
	peer, _, _ := net.SplitHostPort(r.RemoteAddr)
	for _, bucket := range []struct {
		key   string
		limit int
	}{{group + "/peer/" + peer, peerLimit}, {group + "/global", globalLimit}} {
		ok, err := s.db.allow(r.Context(), bucket.key, bucket.limit)
		if err != nil {
			unavailable(w)
			return false
		}
		if !ok {
			w.Header().Set("Retry-After", "60")
			oauthError(w, http.StatusTooManyRequests, "temporarily_unavailable")
			return false
		}
	}
	return true
}

func originAllowed(r *http.Request, u *url.URL) bool {
	origins := r.Header.Values("Origin")
	// Both callers provide public HTTPS URLs. Browsers omit the default port in Origin.
	return len(origins) == 0 || (len(origins) == 1 && origins[0] == u.Scheme+"://"+strings.TrimSuffix(u.Host, ":443"))
}

func (s *server) authorizationMetadata(w http.ResponseWriter) {
	data := map[string]any{
		"issuer": s.cfg.issuer, "authorization_endpoint": s.cfg.issuer + "/authorize",
		"token_endpoint": s.cfg.issuer + "/token", "revocation_endpoint": s.cfg.issuer + "/revoke",
		"response_types_supported": []string{"code"}, "response_modes_supported": []string{"query"},
		"grant_types_supported": grantTypes(true), "scopes_supported": []string{scope},
		"code_challenge_methods_supported": []string{"S256"}, "client_id_metadata_document_supported": true,
		"authorization_response_iss_parameter_supported": true,
		"token_endpoint_auth_methods_supported":          []string{"none", "client_secret_basic", "client_secret_post"},
		"revocation_endpoint_auth_methods_supported":     []string{"none", "client_secret_basic", "client_secret_post"},
	}
	if s.cfg.dcr {
		data["registration_endpoint"] = s.cfg.issuer + "/register"
	}
	writeJSON(w, http.StatusOK, data)
}

func bearer(r *http.Request) string {
	headers := r.Header.Values("Authorization")
	if len(headers) != 1 {
		return ""
	}
	scheme, value, ok := strings.Cut(headers[0], " ")
	if !ok || !strings.EqualFold(scheme, "Bearer") || len(value) > 512 {
		return ""
	}
	value = strings.TrimLeft(value, " ")
	if !bearerToken.MatchString(value) {
		return ""
	}
	return value
}

func (s *server) serveMCP(w http.ResponseWriter, r *http.Request) {
	if !originAllowed(r, s.cfg.resourceURL) {
		http.Error(w, "Origin not allowed", http.StatusForbidden)
		return
	}
	query, err := url.ParseQuery(r.URL.RawQuery)
	if err != nil || query.Has("access_token") || r.Header.Get("Upgrade") != "" {
		http.Error(w, "Invalid MCP request", http.StatusBadRequest)
		return
	}
	token := bearer(r)
	keys := r.Header.Values(apiKeyHeader)
	if len(keys) > 0 && len(r.Header.Values("Authorization")) > 0 {
		http.Error(w, "Supply one MCP credential", http.StatusBadRequest)
		return
	}
	authorized := false
	var identity upstreamIdentity
	if s.cfg.upstreamAuth != "" && len(keys) == 1 && len(keys[0]) <= 512 && bearerToken.MatchString(keys[0]) {
		// The upstream authorizes this credential before running any MCP method.
		authorized = true
		identity.apiKey = keys[0]
	} else if token != "" && len(s.cfg.staticDigest) > 0 && subtle.ConstantTimeCompare(digestBytes(token), s.cfg.staticDigest) == 1 {
		if !s.databaseReady(w, r) {
			return
		}
		authorized = true
		identity.principal = "static"
	} else if opaqueValue.MatchString(token) {
		ctx, cancel := context.WithTimeout(r.Context(), 2*time.Second)
		family, err := s.db.accessGrant(ctx, token, s.cfg.issuer, s.cfg.resource)
		cancel()
		if err != nil {
			http.Error(w, "Service unavailable", http.StatusServiceUnavailable)
			return
		}
		authorized = family.ID != ""
		identity = upstreamIdentity{principal: url.PathEscape(family.Subject), grantID: family.ID}
	}
	challenge := `Bearer resource_metadata="` + s.cfg.resourceURL.Scheme + "://" + s.cfg.resourceURL.Host + metadataPath(s.cfg.resourceURL) + `", scope="` + scope + `"`
	if token != "" || len(r.Header.Values("Authorization")) != 0 || len(keys) != 0 {
		challenge += `, error="invalid_token"`
	}
	if !authorized {
		w.Header().Set("WWW-Authenticate", challenge)
		http.Error(w, "Unauthorized", http.StatusUnauthorized)
		return
	}
	// Bound streamed and fixed-size requests before sending any bytes upstream.
	// MCP responses, including SSE, stream independently.
	if r.ContentLength > s.cfg.maxBody {
		http.Error(w, "MCP request too large", http.StatusRequestEntityTooLarge)
		return
	}
	if r.Body != nil && r.Body != http.NoBody {
		body, err := io.ReadAll(http.MaxBytesReader(w, r.Body, s.cfg.maxBody))
		if err != nil {
			var tooLarge *http.MaxBytesError
			if errors.As(err, &tooLarge) {
				http.Error(w, "MCP request too large", http.StatusRequestEntityTooLarge)
				return
			}
			http.Error(w, "Cannot read MCP request", http.StatusBadRequest)
			return
		}
		r.Body.Close()
		r.Body = io.NopCloser(bytes.NewReader(body))
		r.ContentLength = int64(len(body))
	}
	w.Header().Set("Content-Security-Policy", "default-src 'none'; sandbox; frame-ancestors 'none'")
	if len(s.cfg.grantStatusDigest) > 0 || s.cfg.upstreamAuth != "" {
		identity.authToken = s.cfg.upstreamAuth
		identity.challenge = challenge
		r = r.WithContext(context.WithValue(r.Context(), identityContextKey{}, identity))
	}
	s.proxy.ServeHTTP(w, r)
}

func newProxy(upstream *url.URL, logger *log.Logger) *httputil.ReverseProxy {
	return &httputil.ReverseProxy{
		Transport: &http.Transport{
			DialContext:       (&net.Dialer{Timeout: 5 * time.Second, KeepAlive: 30 * time.Second}).DialContext,
			ForceAttemptHTTP2: true, DisableCompression: true, MaxIdleConns: 32, MaxIdleConnsPerHost: 16,
			IdleConnTimeout: 90 * time.Second, TLSHandshakeTimeout: 5 * time.Second, ResponseHeaderTimeout: 30 * time.Second,
			MaxResponseHeaderBytes: 64 << 10, TLSClientConfig: &tls.Config{MinVersion: tls.VersionTLS12},
		},
		Rewrite: func(p *httputil.ProxyRequest) {
			p.Out.URL.Scheme, p.Out.URL.Host = upstream.Scheme, upstream.Host
			p.Out.URL.Path, p.Out.URL.RawPath = resourcePath(upstream), ""
			p.Out.URL.RawQuery = p.In.URL.RawQuery
			p.Out.Host = upstream.Host
			p.Out.Trailer = nil
			p.Out.TransferEncoding = nil
			for key := range p.Out.Header {
				switch key {
				case "Accept", "Accept-Encoding", "Content-Type", "Content-Encoding", "Last-Event-Id", "Origin":
				default:
					// Keep the Streamable HTTP protocol headers and their MCP extensions.
					if !strings.HasPrefix(key, "Mcp-") || strings.HasPrefix(key, "Mcp-Auth-") || key == apiKeyHeader {
						p.Out.Header.Del(key)
					}
				}
			}
			if identity, ok := p.In.Context().Value(identityContextKey{}).(upstreamIdentity); ok {
				if identity.authToken != "" {
					p.Out.Header.Set(upstreamHeader, identity.authToken)
				}
				if identity.apiKey != "" {
					p.Out.Header.Set("Authorization", "Bearer "+identity.apiKey)
				}
				if identity.principal != "" {
					p.Out.Header.Set(principalHeader, identity.principal)
				}
				if identity.grantID != "" {
					p.Out.Header.Set(grantHeader, identity.grantID)
				}
			}
		},
		ModifyResponse: func(r *http.Response) error {
			if r.StatusCode == http.StatusSwitchingProtocols || (r.StatusCode >= 300 && r.StatusCode < 400 && r.Header.Get("Location") != "") {
				return errUpstreamRedirect
			}
			for _, key := range []string{"Set-Cookie", "Set-Cookie2", "Clear-Site-Data", "Alt-Svc", "Strict-Transport-Security", "Cache-Control", "Expires",
				"Content-Security-Policy", "X-Content-Type-Options", "X-Frame-Options", "Referrer-Policy"} {
				r.Header.Del(key)
				r.Trailer.Del(key)
			}
			for _, headers := range []http.Header{r.Header, r.Trailer} {
				for key := range headers {
					if strings.HasPrefix(key, "Mcp-Auth-") || key == apiKeyHeader || key == "Authorization" {
						headers.Del(key)
					}
				}
			}
			if r.Request != nil && r.StatusCode == http.StatusUnauthorized {
				if identity, ok := r.Request.Context().Value(identityContextKey{}).(upstreamIdentity); ok && identity.authToken != "" {
					r.Header.Set("WWW-Authenticate", identity.challenge)
				}
			}
			return nil
		},
		ErrorLog: log.New(proxyDiagnostics{logger}, "", 0),
		ErrorHandler: func(w http.ResponseWriter, r *http.Request, err error) {
			if !errors.Is(r.Context().Err(), context.Canceled) {
				logger.Printf("MCP upstream request failed reason=%s", outboundReason(err))
			}
			http.Error(w, "MCP upstream unavailable", http.StatusBadGateway)
		},
	}
}
