package main

import (
	"bytes"
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"io"
	"mime"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"time"
	"unicode"
)

var errClient = errors.New("invalid client metadata")

const documentLimit = 64 << 10

type clientMetadata struct {
	ID               string   `json:"client_id,omitempty"`
	Name             string   `json:"client_name,omitempty"`
	Redirects        []string `json:"redirect_uris"`
	Method           string   `json:"token_endpoint_auth_method,omitempty"`
	MethodsSupported []string `json:"token_endpoint_auth_methods_supported,omitempty"`
	Grants           []string `json:"grant_types,omitempty"`
	Responses        []string `json:"response_types,omitempty"`
	Scope            string   `json:"scope,omitempty"`
}

//go:generate go tool mockgen -source=clients.go -destination=resolver_mock_test.go -package=main
type ipResolver interface {
	LookupNetIP(context.Context, string, string) ([]netip.Addr, error)
}

type metadataClient struct {
	http     *http.Client
	cacheKey string
	byID     map[string]*metadataClient
}

func newMetadataClient(trusted []netip.Prefix, resolver ipResolver) *metadataClient {
	dialer := &net.Dialer{Timeout: 3 * time.Second}
	transport := &http.Transport{
		DisableKeepAlives:      true,
		MaxResponseHeaderBytes: documentLimit,
		TLSHandshakeTimeout:    3 * time.Second,
		TLSClientConfig:        &tls.Config{MinVersion: tls.VersionTLS12},
		DialContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
			host, port, err := net.SplitHostPort(addr)
			if err != nil {
				return nil, errClient
			}
			ips, err := approvedAddresses(ctx, resolver, trusted, host)
			if err != nil {
				return nil, err
			}
			var dialFailure error
			for _, ip := range ips {
				conn, err := dialer.DialContext(ctx, network, net.JoinHostPort(ip.String(), port))
				if err == nil {
					return conn, nil
				}
				dialFailure = err
			}
			return nil, cimdFailure(outboundReason(dialFailure))
		},
	}
	var policy []string
	for _, prefix := range trusted {
		policy = append(policy, prefix.String())
	}
	return &metadataClient{http: &http.Client{
		Transport: transport, Timeout: 5 * time.Second,
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}, cacheKey: strings.Join(policy, ",")}
}

// Scoped trust is selected by exact client ID before fetching, not by just the
// connection hostname. Each transport retains the normal DNS and TLS policy.
func newConfiguredMetadataClient(cfg config, resolver ipResolver) *metadataClient {
	mc := newMetadataClient(cfg.trusted, resolver)
	mc.byID = make(map[string]*metadataClient, len(cfg.trustedClients))
	for id, prefixes := range cfg.trustedClients {
		trusted := append(slices.Clone(cfg.trusted), prefixes...)
		mc.byID[id] = newMetadataClient(trusted, resolver)
	}
	return mc
}

func (mc *metadataClient) forID(id string) *metadataClient {
	if scoped := mc.byID[id]; scoped != nil {
		return scoped
	}
	return mc
}

var specialIPv4 = [...]netip.Prefix{
	netip.MustParsePrefix("0.0.0.0/8"), netip.MustParsePrefix("192.0.0.0/24"),
	netip.MustParsePrefix("192.0.2.0/24"), netip.MustParsePrefix("192.88.99.0/24"),
	netip.MustParsePrefix("198.51.100.0/24"), netip.MustParsePrefix("203.0.113.0/24"),
	netip.MustParsePrefix("240.0.0.0/4"),
}

var specialIPv6 = [...]netip.Prefix{
	netip.MustParsePrefix("2001::/23"), netip.MustParsePrefix("2001:db8::/32"),
	netip.MustParsePrefix("2002::/16"), netip.MustParsePrefix("3fff::/20"),
}

var (
	cgnat      = netip.MustParsePrefix("100.64.0.0/10")
	benchmark  = netip.MustParsePrefix("198.18.0.0/15")
	ipv6Global = netip.MustParsePrefix("2000::/3")
)

func approvedAddresses(ctx context.Context, resolver ipResolver, trusted []netip.Prefix, host string) ([]netip.Addr, error) {
	host = strings.TrimSuffix(strings.ToLower(host), ".")
	if host == "localhost" || strings.HasSuffix(host, ".localhost") || len(host) == 0 {
		return nil, cimdFailure("address_blocked")
	}
	ip, err := netip.ParseAddr(host)
	ips := []netip.Addr{ip}
	if err != nil {
		if !strings.Contains(host, ".") {
			return nil, cimdFailure("address_blocked")
		}
		// An absolute lookup prevents resolver search domains from adding local suffixes.
		ips, err = resolver.LookupNetIP(ctx, "ip", host+".")
		if err != nil {
			reason := outboundReason(err)
			if reason == "timeout" || reason == "canceled" {
				return nil, cimdFailure(reason)
			}
			return nil, cimdFailure("dns_lookup")
		}
		if len(ips) == 0 || len(ips) > 32 {
			return nil, cimdFailure("dns_answers")
		}
	}
	for i, ip := range ips {
		if ip.Zone() != "" || !publicAddress(ip.Unmap(), trusted) {
			return nil, cimdFailure("address_blocked")
		}
		ips[i] = ip.Unmap()
	}
	return ips, nil
}

func publicAddress(ip netip.Addr, trusted []netip.Prefix) bool {
	if !ip.IsGlobalUnicast() || ip.IsLoopback() || ip.IsLinkLocalUnicast() ||
		ip == netip.MustParseAddr("100.100.100.200") || ip == netip.MustParseAddr("168.63.129.16") ||
		ip == netip.MustParseAddr("fd00:ec2::254") {
		return false
	}
	if ip.IsPrivate() || cgnat.Contains(ip) || benchmark.Contains(ip) {
		return slices.ContainsFunc(trusted, func(p netip.Prefix) bool { return p.Contains(ip) })
	}
	if ip.Is4() {
		return !slices.ContainsFunc(specialIPv4[:], func(p netip.Prefix) bool { return p.Contains(ip) })
	}
	return ipv6Global.Contains(ip) && !slices.ContainsFunc(specialIPv6[:], func(p netip.Prefix) bool { return p.Contains(ip) })
}

func visible(s string, max int) bool {
	return len(s) <= max && !strings.ContainsFunc(s, func(r rune) bool {
		return unicode.IsControl(r) || unicode.Is(unicode.Cf, r)
	})
}

func validCIMD(raw string) bool {
	u, err := url.Parse(raw)
	if err != nil || u.Scheme != "https" || u.Hostname() == "" || u.User != nil || u.Path == "" ||
		strings.ContainsAny(raw, "#\\ \t\r\n") || !visible(raw, 2048) || strings.Contains(u.Host, "%") {
		return false
	}
	for segment := range strings.SplitSeq(u.Path, "/") {
		if segment == "." || segment == ".." || strings.Contains(segment, "\\") {
			return false
		}
	}
	return true
}

func redirectURL(raw string) (*url.URL, bool) {
	u, err := url.Parse(raw)
	if err != nil || u.Hostname() == "" || u.User != nil || strings.Contains(u.Host, "%") ||
		strings.ContainsAny(raw, "#\\ \t\r\n") || !visible(raw, 2048) ||
		(u.Scheme != "https" && (u.Scheme != "http" || !loopbackHost(u.Hostname()))) {
		return nil, false
	}
	q, err := url.ParseQuery(u.RawQuery)
	for _, k := range []string{"code", "error", "error_description", "error_uri", "state", "iss"} {
		if q.Has(k) {
			return nil, false
		}
	}
	return u, err == nil
}

func loopbackIP(host string) bool {
	ip, err := netip.ParseAddr(host)
	return err == nil && ip.IsLoopback()
}

func loopbackHost(host string) bool { return strings.EqualFold(host, "localhost") || loopbackIP(host) }

func redirectMatches(registered []string, raw string) bool {
	if slices.Contains(registered, raw) {
		return true
	}
	u, ok := redirectURL(raw)
	if !ok || u.Scheme != "http" || !loopbackIP(u.Hostname()) {
		return false
	}
	for _, r := range registered {
		v, _ := url.Parse(r)
		if v.Scheme == u.Scheme && v.Hostname() == u.Hostname() && v.EscapedPath() == u.EscapedPath() &&
			v.RawQuery == u.RawQuery && v.ForceQuery == u.ForceQuery {
			return true
		}
	}
	return false
}

func parseDocument(body []byte) (clientMetadata, error) {
	var m clientMetadata
	decoder := json.NewDecoder(bytes.NewReader(body))
	marker, err := decoder.Token()
	if err != nil || marker != json.Delim('{') {
		return m, errClient
	}
	keys := map[string]bool{}
	for decoder.More() {
		key, err := decoder.Token()
		if err != nil {
			return m, errClient
		}
		name := strings.ToLower(key.(string))
		if keys[name] {
			return m, errClient
		}
		keys[name] = true
		var value json.RawMessage
		if err := decoder.Decode(&value); err != nil {
			return m, errClient
		}
	}
	if err := json.Unmarshal(body, &m); err != nil || keys["client_secret"] || keys["client_secret_expires_at"] {
		return m, errClient
	}
	return m, nil
}

func validateMetadata(m clientMetadata, id string) (client, bool) {
	c := client{id: id, name: m.Name, redirects: m.Redirects, method: m.Method}
	if id != "" {
		if m.ID != id || strings.TrimSpace(m.Name) == "" {
			return c, false
		}
		// The server supports only public CIMD clients. A client with a
		// different preferred method must explicitly advertise none as an
		// alternative; never silently downgrade a confidential-only client.
		if m.MethodsSupported != nil {
			if !slices.Contains(m.MethodsSupported, "none") {
				return c, false
			}
			c.method = "none"
		} else if c.method == "" {
			c.method = "none"
		}
		if c.method != "none" {
			return c, false
		}
	} else {
		if m.ID != "" {
			return c, false
		}
		if c.method == "" {
			c.method = "client_secret_basic"
		}
		if c.method != "none" && c.method != "client_secret_basic" && c.method != "client_secret_post" {
			return c, false
		}
	}
	if !visible(m.Name, 160) || len(m.Redirects) == 0 || len(m.Redirects) > 16 ||
		(m.Scope != "" && m.Scope != scope) {
		return c, false
	}
	if m.Responses != nil && (!slices.Contains(m.Responses, "code") ||
		(id == "" && !slices.Equal(m.Responses, []string{"code"}))) {
		return c, false
	}
	for _, uri := range m.Redirects {
		if _, ok := redirectURL(uri); !ok {
			return c, false
		}
	}
	if m.Grants != nil {
		if !slices.Contains(m.Grants, "authorization_code") {
			return c, false
		}
		// CIMD documents describe a client's full capabilities, not a DCR
		// request for every listed grant. Only code and refresh can be used
		// here. Keep DCR's existing strict server-side registration policy.
		if id == "" {
			if len(m.Grants) > 2 {
				return c, false
			}
			for _, grant := range m.Grants {
				if grant != "authorization_code" && grant != "refresh_token" {
					return c, false
				}
			}
		}
	}
	c.refresh = slices.Contains(m.Grants, "refresh_token")
	return c, true
}

func (mc *metadataClient) discover(ctx context.Context, db *store, id string) (client, error) {
	mc = mc.forID(id)
	key := digest(mc.cacheKey + "\n" + id)
	cached, err := db.cachedDocument(ctx, key)
	if err == nil {
		return decodeClient(cached, id)
	}
	if !errors.Is(err, errMissing) {
		return client{}, err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, id, nil)
	if err != nil {
		return client{}, errClient
	}
	req.Header.Set("Accept", "application/json")
	resp, err := mc.http.Do(req)
	if err != nil {
		return client{}, cimdFailure(outboundReason(err))
	}
	defer resp.Body.Close()
	if resp.StatusCode >= 300 && resp.StatusCode < 400 {
		return client{}, cimdFailure("redirect_refused")
	}
	if resp.StatusCode != http.StatusOK {
		return client{}, cimdFailure("http_status")
	}
	if !jsonMediaType(resp.Header.Get("Content-Type")) {
		return client{}, cimdFailure("content_type")
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, documentLimit+1))
	if err != nil {
		return client{}, cimdFailure(outboundReason(err))
	}
	if len(body) > documentLimit {
		return client{}, cimdFailure("document_size")
	}
	c, err := decodeClient(body, id)
	if err != nil {
		return client{}, err
	}
	if seconds := cacheSeconds(resp.Header); seconds > 0 {
		sanitized, err := json.Marshal(clientMetadata{ID: id, Name: c.name, Redirects: c.redirects,
			Method: c.method, Grants: grantTypes(c.refresh)})
		if err != nil {
			return client{}, err
		}
		if err := db.cacheDocument(ctx, key, sanitized, seconds); err != nil {
			return client{}, err
		}
	}
	return c, nil
}

func grantTypes(refresh bool) []string {
	if refresh {
		return []string{"authorization_code", "refresh_token"}
	}
	return []string{"authorization_code"}
}

func decodeClient(body []byte, id string) (client, error) {
	m, err := parseDocument(body)
	if err != nil {
		return client{}, err
	}
	c, ok := validateMetadata(m, id)
	if !ok {
		return client{}, errClient
	}
	return c, nil
}

func jsonMediaType(raw string) bool {
	media, _, err := mime.ParseMediaType(raw)
	return err == nil && (media == "application/json" || (strings.HasPrefix(media, "application/") && strings.HasSuffix(media, "+json")))
}

func cacheSeconds(headers http.Header) int {
	if headers.Get("Vary") != "" {
		return 0
	}
	maxAge := 0
	for directive := range strings.SplitSeq(strings.Join(headers.Values("Cache-Control"), ","), ",") {
		name, value, _ := strings.Cut(strings.TrimSpace(strings.ToLower(directive)), "=")
		switch name {
		case "private", "no-cache", "no-store":
			return 0
		case "max-age", "s-maxage":
			n, err := strconv.Atoi(strings.Trim(value, `"`))
			if err != nil || n <= 0 {
				return 0
			}
			if maxAge == 0 || n < maxAge {
				maxAge = n
			}
		}
	}
	age, _ := strconv.Atoi(headers.Get("Age"))
	if age < 0 || age >= maxAge {
		return 0
	}
	return min(maxAge-age, 300)
}
