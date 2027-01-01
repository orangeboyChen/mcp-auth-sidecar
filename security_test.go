package main

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"net/url"
	"strings"
	"sync/atomic"

	. "github.com/onsi/ginkgo/v2"
	. "github.com/onsi/gomega"
	"go.uber.org/mock/gomock"
)

type roundTripFunc func(*http.Request) (*http.Response, error)

func (f roundTripFunc) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

var _ = Describe("defensive configuration and URL policy", func() {
	It("requires HTTPS, a valid password hash, and valid OIDC settings", func() {
		defaults := envFixture()
		delete(defaults, "ENABLE_DCR")
		cfg, err := loadConfig(lookup(defaults))
		Expect(err).NotTo(HaveOccurred())
		Expect(cfg.maxBody).To(Equal(int64(8 << 20)))
		Expect(cfg.dcr).To(BeFalse())
		Expect(cfg.upstream.String()).To(Equal("http://127.0.0.1:3000/mcp"))
		for _, tt := range []struct{ key, value string }{
			{"DATABASE_URL", ""}, {"ISSUER_URL", "http://example.test"}, {"ISSUER_URL", "https://example.test/"},
			{"ISSUER_URL", "https://UPPER.test"}, {"RESOURCE_URL", "https://example.test/mcp#fragment"},
			{"RESOURCE_URL", "https://example.test/mcp%2falias"}, {"RESOURCE_URL", "https://example.test/healthz"},
			{"RESOURCE_URL", "HTTPS://example.test/mcp"}, {"RESOURCE_URL", "https://example.test:65536/mcp"},
			{"RESOURCE_URL", "https://example.test/mcp//"}, {"UPSTREAM_URL", "http://localhost:/mcp"},
			{"RESOURCE_URL", "https://example.test/auth/token"}, {"RESOURCE_URL", "https://example.test/.well-known/oauth-authorization-server/auth"},
			{"UPSTREAM_URL", "http://user:password@localhost/mcp"}, {"UPSTREAM_URL", "http://localhost/mcp?q=1"},
			{"UPSTREAM_URL", "http://localhost/mcp/../file"},
			{"MAX_REQUEST_BYTES", "invalid"}, {"MAX_REQUEST_BYTES", "0"}, {"MAX_REQUEST_BYTES", "70000000"},
			{"ENABLE_DCR", "maybe"}, {"CIMD_TRUSTED_CIDRS", "198.18.0.0/99"}, {"CIMD_TRUSTED_CIDRS", "0.0.0.0/0"},
			{"REFRESH_TOKEN_TTL", "500ms"},
			{"REFRESH_TOKEN_SLIDING", "maybe"}, {"REFRESH_TOKEN_MAX_LIFETIME", "invalid"},
			{"CIMD_TRUSTED_CIDRS", "::ffff:198.18.0.0/112"}, {"OIDC_ISSUER_URL", "http://oidc.example.test"},
			{"OIDC_ALLOWED_SUBJECTS", "user-a,,user-b"}, {"OIDC_ALLOWED_EMAILS", "not-an-email"},
			{"OIDC_ALLOWED_EMAILS", "owner@example.test,,other@example.test"}, {"OIDC_ALLOWED_EMAILS", "Owner <owner@example.test>"},
		} {
			env := envFixture()
			env[tt.key] = tt.value
			_, err := loadConfig(lookup(env))
			Expect(err).To(HaveOccurred(), tt.key+"="+tt.value)
		}
		env := envFixture()
		env["ENABLE_DCR"] = "false"
		env["MAX_REQUEST_BYTES"] = "900"
		env["CIMD_TRUSTED_CIDRS"] = "198.18.0.0/15, fd12:3456::/48"
		env["OIDC_ISSUER_URL"] = "https://oidc.example.test/"
		env["OIDC_CLIENT_ID"] = "sidecar"
		env["OIDC_CLIENT_SECRET"] = "local-fixture"
		env["OIDC_ALLOWED_SUBJECTS"] = "immutable-a, immutable-b"
		cfg, err = loadConfig(lookup(env))
		Expect(err).NotTo(HaveOccurred())
		Expect(cfg.trusted).To(HaveLen(2))
		Expect(cfg.oidcSubjects).To(Equal(map[string]bool{"immutable-a": true, "immutable-b": true}))
		Expect(cfg.oidcIssuer).To(Equal("https://oidc.example.test/"))
		Expect(cfg.dcr).To(BeFalse())
		Expect(cfg.maxBody).To(Equal(int64(900)))
		env["REFRESH_TOKEN_SLIDING"], env["REFRESH_TOKEN_MAX_LIFETIME"] = "true", "1h"
		_, err = loadConfig(lookup(env))
		Expect(err).To(MatchError(ContainSubstring("REFRESH_TOKEN_MAX_LIFETIME")))
		delete(env, "REFRESH_TOKEN_MAX_LIFETIME")
		env["RESOURCE_URL"] = "https://example.test/"
		cfg, err = loadConfig(lookup(env))
		Expect(err).NotTo(HaveOccurred())
		Expect(metadataPath(cfg.resourceURL)).To(Equal("/.well-known/oauth-protected-resource"))
	})

	It("configures exact CIMD metadata URLs without changing global address trust", func() {
		const id = "https://private.example.test:8443/oauth/client.json?tenant=one"
		env := envFixture()
		env["CIMD_TRUSTED_CIDRS"] = "198.18.0.0/15"
		env["CIMD_TRUSTED_CLIENTS"] = fmt.Sprintf(`[{"url":%q,"cidrs":["10.42.0.5/32","fd12:3456::2/128"]}]`, id)
		cfg, err := loadConfig(lookup(env))
		Expect(err).NotTo(HaveOccurred())
		Expect(cfg.trusted).To(Equal([]netip.Prefix{netip.MustParsePrefix("198.18.0.0/15")}))
		Expect(cfg.trustedClients).To(Equal(map[string][]netip.Prefix{id: {netip.MustParsePrefix("10.42.0.5/32"), netip.MustParsePrefix("fd12:3456::2/128")}}))
		for _, raw := range []string{"invalid", "null", "{}", "[] []", `[{"url":"https://private.example.test/meta","cidrs":["10.42.0.5/32"],"extra":true}]`, `[{"url":"http://private.example.test/meta","cidrs":["10.42.0.5/32"]}]`,
			`[{"url":"https://private.example.test/meta","cidrs":[]}]`,
			`[{"url":"https://private.example.test/meta","cidrs":["0.0.0.0/0"]}]`,
			`[{"url":"https://private.example.test/meta","cidrs":["::ffff:10.42.0.5/128"]}]`,
			fmt.Sprintf(`[{"url":%q,"cidrs":["10.42.0.5/32"]},{"url":%q,"cidrs":["10.42.0.6/32"]}]`, id, id),
		} {
			env["CIMD_TRUSTED_CLIENTS"] = raw
			_, err := loadConfig(lookup(env))
			Expect(err).To(MatchError(ContainSubstring("CIMD_TRUSTED_CLIENTS")), raw)
		}
	})

	It("keeps scoped trust isolated by full client ID and rejects unsafe DNS answers", func(ctx SpecContext) {
		const id = "https://private.example.test:8443/oauth/client.json?tenant=one"
		cfg := fixtureConfig("")
		cfg.trustedClients = map[string][]netip.Prefix{id: {
			netip.MustParsePrefix("10.42.0.5/32"),
			netip.MustParsePrefix("fd00::/8"),
		}}
		resolver := NewMockipResolver(gomock.NewController(GinkgoT()))
		private := netip.MustParseAddr("10.42.0.5")
		resolver.EXPECT().LookupNetIP(gomock.Any(), "ip", "private.example.test.").Return([]netip.Addr{private}, nil).Times(4)
		mc := newConfiguredMetadataClient(cfg, resolver)
		Expect(mc.forID(id)).NotTo(BeIdenticalTo(mc))
		Expect(mc.forID(id).cacheKey).NotTo(Equal(mc.cacheKey))
		stopped, cancel := context.WithCancel(ctx)
		cancel()
		// A canceled dial exercises the numeric address check without accessing a network.
		dial := func(clientID string, dialCtx context.Context) error {
			transport := mc.forID(clientID).http.Transport.(*http.Transport)
			_, err := transport.DialContext(dialCtx, "tcp", "private.example.test:8443")
			return err
		}
		Expect(outboundReason(dial(id, stopped))).To(Equal("canceled"))
		for _, other := range []string{"https://private.example.test/oauth/client.json?tenant=one",
			"https://private.example.test:8443/oauth/admin.json?tenant=one",
			"https://private.example.test:8443/oauth/client.json?tenant=two"} {
			Expect(mc.forID(other)).To(BeIdenticalTo(mc))
			Expect(outboundReason(dial(other, ctx))).To(Equal("address_blocked"))
		}
		for _, blocked := range []netip.Addr{
			netip.MustParseAddr("10.42.0.6"),
			netip.MustParseAddr("127.0.0.1"),
			netip.MustParseAddr("169.254.169.254"),
			netip.MustParseAddr("fd00:ec2::254"),
		} {
			resolver.EXPECT().LookupNetIP(gomock.Any(), "ip", "private.example.test.").Return([]netip.Addr{private, blocked}, nil)
			Expect(outboundReason(dial(id, ctx))).To(Equal("address_blocked"))
		}
	})

	It("validates client identifier and redirect syntax, allowing native loopback port selection", func() {
		for _, raw := range []string{"http://example.test/meta", "https://example.test", "https://user@example.test/m",
			"https://example.test/a/../m", "https://example.test/%2e/m", "https://example.test/a/%5ctest",
			"https://example.test/meta#", "https://example.test/a%00b\n", "https://[fe80::1%25zone]/metadata"} {
			Expect(validCIMD(raw)).To(BeFalse(), raw)
		}
		Expect(validCIMD("https://example.test:8443/client.json?ref=one")).To(BeTrue())
		redirects := []string{"http://127.0.0.1:1/callback", "http://[::1]:1/callback", "http://localhost:1/callback", "https://app.example.test/cb"}
		Expect(redirectMatches(redirects, "http://127.0.0.1:32010/callback")).To(BeTrue())
		Expect(redirectMatches(redirects, "http://[::1]:32010/callback")).To(BeTrue())
		Expect(redirectMatches(redirects, "http://localhost:32010/callback")).To(BeFalse())
		Expect(redirectMatches(redirects, "https://app.example.test/cb/")).To(BeFalse())
		Expect(redirectMatches(redirects, "http://127.0.0.1:32010/callback?extra=1")).To(BeFalse())
		for _, raw := range []string{"javascript:alert(1)", "http://example.test/cb", "https://example.test/cb#",
			"https://operator@elsewhere.test/cb", "https://example.test/cb?invalid=%qq", "https://example.test/cb?iss=other"} {
			_, ok := redirectURL(raw)
			Expect(ok).To(BeFalse(), raw)
		}
	})

	It("rejects every DNS answer if any address violates the boundary and pins approved numeric addresses", func(ctx SpecContext) {
		resolver := NewMockipResolver(gomock.NewController(GinkgoT()))
		public := netip.MustParseAddr("93.184.216.34")
		fake := netip.MustParseAddr("198.18.22.15")
		resolver.EXPECT().LookupNetIP(gomock.Any(), "ip", "public.example.").Return([]netip.Addr{public}, nil)
		resolver.EXPECT().LookupNetIP(gomock.Any(), "ip", "mixed.example.").Return([]netip.Addr{public, netip.MustParseAddr("::ffff:127.0.0.1")}, nil)
		resolver.EXPECT().LookupNetIP(gomock.Any(), "ip", "missing.example.").Return(nil, errors.New("lookup failed"))
		resolver.EXPECT().LookupNetIP(gomock.Any(), "ip", "empty.example.").Return(nil, nil)
		resolver.EXPECT().LookupNetIP(gomock.Any(), "ip", "proxy.example.").Return([]netip.Addr{fake}, nil).Times(2)
		addresses, err := approvedAddresses(ctx, resolver, nil, "PUBLIC.example.")
		Expect(err).NotTo(HaveOccurred())
		Expect(addresses).To(Equal([]netip.Addr{public}))
		for _, host := range []string{"mixed.example", "missing.example", "empty.example", "proxy.example", "localhost",
			"test.localhost", "no-dots", "127.0.0.1", "0.0.0.0", "169.254.169.254", "100.64.10.10",
			"198.51.100.1", "2001:db8::1", "2002::1", "64:ff9b::a00:2", "fd00::1", "fe80::1%interface"} {
			_, err := approvedAddresses(ctx, resolver, nil, host)
			Expect(err).To(MatchError(errClient), host)
		}
		trusted := []netip.Prefix{netip.MustParsePrefix("198.18.0.0/15"), netip.MustParsePrefix("10.1.0.0/16"), netip.MustParsePrefix("fd00::/8"), netip.MustParsePrefix("100.64.0.0/10")}
		addresses, err = approvedAddresses(ctx, resolver, trusted, "proxy.example")
		Expect(err).NotTo(HaveOccurred())
		Expect(addresses).To(Equal([]netip.Addr{fake}))
		for _, host := range []string{"10.1.0.2", "fd00::2", "2606:4700::1", "::ffff:9.9.9.9"} {
			_, err := approvedAddresses(ctx, resolver, trusted, host)
			Expect(err).NotTo(HaveOccurred(), host)
		}
		for _, host := range []string{"10.2.0.2", "100.100.100.200", "fd00:ec2::254", "168.63.129.16", "192.0.0.1", "255.255.255.255"} {
			_, err := approvedAddresses(ctx, resolver, trusted, host)
			Expect(err).To(MatchError(errClient), host)
		}
		mc := newMetadataClient(trusted, resolver)
		_, err = mc.http.Get("https://127.0.0.1/client.json")
		Expect(err).To(MatchError(ContainSubstring("invalid client metadata")))
		// A canceled dial to an approved address must fail without resolving a second time.
		stopped, cancel := context.WithCancel(ctx)
		cancel()
		transport := mc.http.Transport.(*http.Transport)
		_, err = transport.DialContext(stopped, "tcp", "9.9.9.9:443")
		Expect(err).To(MatchError(errClient))
		_, err = transport.DialContext(ctx, "tcp", "missing-port")
		Expect(err).To(MatchError(errClient))
	})

	It("allows an exact verified email instead of an immutable subject in OIDC configuration", func() {
		env := envFixture()
		env["OIDC_ISSUER_URL"] = "https://identity.example.test"
		env["OIDC_CLIENT_ID"] = "fixture"
		env["OIDC_CLIENT_SECRET"] = "synthetic-secret"
		delete(env, "OIDC_ALLOWED_SUBJECTS")
		_, err := loadConfig(lookup(env))
		Expect(err).To(MatchError(ContainSubstring("allowed subjects or verified emails")))
		env["OIDC_ALLOWED_EMAILS"] = "owner@example.test, other@example.test"
		cfg, err := loadConfig(lookup(env))
		Expect(err).NotTo(HaveOccurred())
		Expect(cfg.oidcSubjects).To(BeEmpty())
		Expect(cfg.oidcEmails).To(Equal(map[string]bool{"owner@example.test": true, "other@example.test": true}))
		delete(env, "OIDC_ISSUER_URL")
		delete(env, "OIDC_CLIENT_ID")
		delete(env, "OIDC_CLIENT_SECRET")
		delete(env, "OIDC_ALLOWED_EMAILS")
		_, err = loadConfig(lookup(env))
		Expect(err).To(MatchError(ContainSubstring("OIDC requires an HTTPS issuer")))
	})

	It("validates metadata fields and cache freshness without accepting malformed or ambiguous JSON", func() {
		for _, body := range []string{
			`{"redirect_uris":[}`, `null`, `{"client_name":1}`, `{"client_id":"a","Client_ID":"b"}`,
			`{"client_secret":null}`, `{"client_secret_expires_at":0}`, `{"redirect_uris":[]} {}`,
			`{"redirect_uris":["https://app.example.test/cb"],"token_endpoint_auth_method":"unsupported"}`,
			`{"redirect_uris":["https://app.example.test/cb"],"grant_types":["refresh_token"]}`,
			`{"redirect_uris":["https://app.example.test/cb"],"grant_types":["authorization_code","custom"]}`,
			`{"redirect_uris":["https://app.example.test/cb"],"response_types":["token"]}`,
			`{"redirect_uris":["https://app.example.test/cb"],"client_id":"assigned-by-server"}`,
		} {
			_, err := decodeClient([]byte(body), "")
			Expect(err).To(MatchError(errClient), body)
		}
		id := "https://app.example.test/metadata"
		for _, fields := range []string{`"client_name":""`, `"client_name":"App","token_endpoint_auth_method":"client_secret_basic"`} {
			body := fmt.Sprintf(`{"client_id":%q,"redirect_uris":["https://app.example.test/cb"],%s}`, id, fields)
			_, err := decodeClient([]byte(body), id)
			Expect(err).To(MatchError(errClient))
		}
		for _, tt := range []struct {
			header  http.Header
			seconds int
		}{
			{http.Header{"Cache-Control": {"max-age=400"}}, 300},
			{http.Header{"Cache-Control": {"max-age=60", "s-maxage=40"}, "Age": {"15"}}, 25},
			{http.Header{"Cache-Control": {"max-age=60,no-store"}}, 0},
			{http.Header{"Cache-Control": {"max-age=60,private"}}, 0},
			{http.Header{"Cache-Control": {"max-age=60,no-cache"}}, 0},
			{http.Header{"Cache-Control": {"max-age=invalid"}}, 0},
			{http.Header{"Cache-Control": {"max-age=40"}, "Age": {"40"}}, 0},
			{http.Header{"Cache-Control": {"max-age=40"}, "Age": {"-20"}}, 0},
			{http.Header{"Cache-Control": {"max-age=60"}, "Vary": {"Accept"}}, 0},
			{nil, 0},
		} {
			Expect(cacheSeconds(tt.header)).To(Equal(tt.seconds))
		}
	})

	It("negotiates only explicitly supported public CIMD capabilities", func() {
		const id = "https://chatgpt.com/oauth/client.json"
		const callback = "https://chatgpt.com/connector_platform_oauth_redirect"
		// Snapshot of the public client document observed on 2026-12-23.
		doc := `{"client_id":"https://chatgpt.com/oauth/client.json","client_uri":"https://chatgpt.com/","client_ip_ranges_uri":"https://openai.com/chatgpt-connectors-oauth.json","redirect_uris":["https://chatgpt.com/connector_platform_oauth_redirect"],"client_name":"ChatGPT","logo_uri":"https://persistent.oaistatic.com/sonic/misc/openai-logo.png","token_endpoint_auth_method":"private_key_jwt","token_endpoint_auth_methods_supported":["none","private_key_jwt"],"grant_types":["authorization_code","refresh_token","urn:ietf:params:oauth:grant-type:jwt-bearer"],"response_types":["code"],"token_endpoint_auth_signing_alg":"RS256","jwks_uri":"https://chatgpt.com/oauth/jwks.json"}`
		c, err := decodeClient([]byte(doc), id)
		Expect(err).NotTo(HaveOccurred())
		Expect(c.method).To(Equal("none"))
		Expect(c.refresh).To(BeTrue())
		Expect(c.redirects).To(Equal([]string{callback}))
		Expect(redirectMatches(c.redirects, callback)).To(BeTrue())
		id2 := "https://generic.example.test/client.json"
		for _, tt := range []struct {
			fields         string
			valid, refresh bool
		}{
			{`"token_endpoint_auth_method":"none","grant_types":["authorization_code","refresh_token","custom"],"response_types":["code","token"]`, true, true},
			{`"token_endpoint_auth_method":"private_key_jwt","token_endpoint_auth_methods_supported":["private_key_jwt","none"],"grant_types":["authorization_code","custom"]`, true, false},
			{`"token_endpoint_auth_methods_supported":["none"],"grant_types":["authorization_code"]`, true, false},
			{`"token_endpoint_auth_method":"private_key_jwt"`, false, false},
			{`"token_endpoint_auth_method":"private_key_jwt","token_endpoint_auth_methods_supported":["private_key_jwt"]`, false, false},
			{`"token_endpoint_auth_method":"none","token_endpoint_auth_methods_supported":[]`, false, false},
			{`"token_endpoint_auth_method":"private_key_jwt","token_endpoint_auth_methods_supported":"none"`, false, false},
			{`"token_endpoint_auth_method":"none","grant_types":["refresh_token","custom"]`, false, false},
			{`"token_endpoint_auth_method":"none","response_types":["token"]`, false, false},
		} {
			body := fmt.Sprintf(`{"client_id":%q,"client_name":"Generic","redirect_uris":[%q],%s}`, id2, callback, tt.fields)
			c, err := decodeClient([]byte(body), id2)
			if tt.valid {
				Expect(err).NotTo(HaveOccurred(), tt.fields)
				Expect(c.method).To(Equal("none"))
				Expect(c.refresh).To(Equal(tt.refresh))
			} else {
				Expect(err).To(MatchError(errClient), tt.fields)
			}
		}
		// DCR must not gain new auth methods, response types or grant types.
		for _, fields := range []string{
			`"token_endpoint_auth_method":"private_key_jwt","token_endpoint_auth_methods_supported":["none"]`,
			`"token_endpoint_auth_method":"none","grant_types":["authorization_code","refresh_token","custom"]`,
			`"token_endpoint_auth_method":"none","response_types":["code","token"]`,
		} {
			body := fmt.Sprintf(`{"client_name":"DCR","redirect_uris":[%q],%s}`, callback, fields)
			_, err := decodeClient([]byte(body), "")
			Expect(err).To(MatchError(errClient))
		}
	})

	It("rejects unsupported CLI arguments and invalid database configuration", func(ctx SpecContext) {
		Expect(run(ctx, []string{"--wrong"}, lookup(nil), ":8080", nil)).To(MatchError(ContainSubstring("usage:")))
		Expect(run(ctx, nil, lookup(nil), ":8080", nil)).To(MatchError("DATABASE_URL is required"))
		_, err := openStore(ctx, "socket not a URL")
		Expect(err).To(MatchError("DATABASE_URL must be a PostgreSQL URL"))
	})
})

var _ = Describe("CIMD authorization with a synthetic metadata endpoint", func() {
	It("uses scoped metadata trust through authorization and does not reuse its cache after removal", func(ctx SpecContext) {
		const id = "https://private.example.test:8443/oauth/client.json"
		db := integrationDB(ctx)
		cfg := fixtureConfig("")
		cfg.trustedClients = map[string][]netip.Prefix{id: {netip.MustParsePrefix("10.42.0.5/32")}}
		resolver := NewMockipResolver(gomock.NewController(GinkgoT()))
		resolver.EXPECT().LookupNetIP(gomock.Any(), "ip", "private.example.test.").Return([]netip.Addr{netip.MustParseAddr("10.42.0.5")}, nil).Times(2)
		var hits atomic.Int32
		fixture := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			defer GinkgoRecover()
			hits.Add(1)
			Expect(r.URL.Path).To(Equal("/oauth/client.json"))
			w.Header().Set("Content-Type", "application/json")
			w.Header().Set("Cache-Control", "max-age=120")
			_, _ = fmt.Fprintf(w, `{"client_id":%q,"client_name":"Private metadata client","redirect_uris":[%q]}`, id, fixtureRedirect)
		}))
		DeferCleanup(fixture.Close)
		svc := newServer(cfg, db)
		svc.metadata = newConfiguredMetadataClient(cfg, resolver)
		// Remap the scoped transport to the synthetic TLS listener. The DNS/IP
		// policy itself is separately exercised with the real transport above.
		target, err := url.Parse(fixture.URL)
		Expect(err).NotTo(HaveOccurred())
		transport := fixture.Client().Transport.(*http.Transport).Clone()
		transport.DialContext = func(ctx context.Context, network, _ string) (net.Conn, error) {
			return (&net.Dialer{}).DialContext(ctx, network, target.Host)
		}
		transport.TLSClientConfig.ServerName = "example.com"
		svc.metadata.forID(id).http.Transport = transport
		ts, h := site(svc)
		q := authorizeFields(id, randomValue())
		_ = startLogin(h, ts.URL, q)
		_ = startLogin(h, ts.URL, q)
		Expect(hits.Load()).To(Equal(int32(1)))
		q.Set("client_id", id+"?alternate=true")
		response := request(h, "GET", ts.URL+"/auth/authorize?"+q.Encode(), "", "")
		Expect(response.StatusCode).To(Equal(400))
		Expect(bodyOf(response)).To(ContainSubstring("invalid_client"))
		cfg.trustedClients = nil
		svc.metadata = newConfiguredMetadataClient(cfg, resolver)
		q.Set("client_id", id)
		response = request(h, "GET", ts.URL+"/auth/authorize?"+q.Encode(), "", "")
		Expect(response.StatusCode).To(Equal(400))
		Expect(bodyOf(response)).To(ContainSubstring("invalid_client"))
		Expect(hits.Load()).To(Equal(int32(1)))
	})

	It("consumes valid HTTPS client metadata and caches only fresh validated documents", func(ctx SpecContext) {
		db := integrationDB(ctx)
		cfg := fixtureConfig("")
		var hits atomic.Int32
		fixture := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			defer GinkgoRecover()
			hits.Add(1)
			Expect(r.Header.Get("Accept")).To(Equal("application/json"))
			Expect(r.Header.Get("Cookie")).To(BeEmpty())
			switch r.URL.Path {
			case "/redirect":
				http.Redirect(w, r, "https://127.0.0.1/admin", http.StatusFound)
				return
			case "/wrong-type":
				w.Header().Set("Content-Type", "text/plain")
				w.WriteHeader(200)
				return
			case "/huge":
				w.Header().Set("Content-Type", "application/json")
				_, _ = io.WriteString(w, strings.Repeat("x", documentLimit+1))
				return
			case "/broken":
				w.Header().Set("Content-Type", "application/json")
				w.Header().Set("Content-Length", "100")
				_, _ = io.WriteString(w, `{`)
				return
			}
			w.Header().Set("Content-Type", "application/oauth-client+json")
			w.Header().Set("Cache-Control", "public, max-age=120")
			id := "https://metadata.fixture.test" + r.URL.Path
			if r.URL.Path == "/wrong-id" {
				id += "-mismatch"
			}
			_, _ = fmt.Fprintf(w, `{"client_id":%q,"client_name":"Synthetic <metadata> client","redirect_uris":[%q],"token_endpoint_auth_method":"private_key_jwt","token_endpoint_auth_methods_supported":["none","private_key_jwt"],"grant_types":["authorization_code","refresh_token","urn:ietf:params:oauth:grant-type:jwt-bearer"],"response_types":["code"]}`, id, fixtureRedirect)
		}))
		DeferCleanup(fixture.Close)
		svc := newServer(cfg, db)
		// The fixture remaps an approved synthetic hostname to the test TLS listener.
		// Resolver and address policy are exercised independently, including the real
		// metadata transport refusing a loopback destination.
		target, err := url.Parse(fixture.URL)
		Expect(err).NotTo(HaveOccurred())
		transport := fixture.Client().Transport.(*http.Transport).Clone()
		transport.DialContext = func(ctx context.Context, network, _ string) (net.Conn, error) {
			return (&net.Dialer{}).DialContext(ctx, network, target.Host)
		}
		transport.TLSClientConfig.ServerName = "example.com"
		svc.metadata.http.Transport = transport

		ts, h := site(svc)
		id := "https://metadata.fixture.test/valid"
		verifier := randomValue()
		q := authorizeFields(id, verifier)
		session := startLogin(h, ts.URL, q)
		Expect(hits.Load()).To(Equal(int32(1)))
		_ = startLogin(h, ts.URL, q)
		Expect(hits.Load()).To(Equal(int32(1)))
		code := approve(h, ts.URL, session).Query().Get("code")
		exchange := exchangeFields(id, verifier, code)
		exchange.Set("client_assertion_type", "urn:ietf:params:oauth:client-assertion-type:jwt-bearer")
		exchange.Set("client_assertion", "synthetic-unsupported-assertion")
		rejected := post(h, ts.URL, "/auth/token", exchange)
		Expect(rejected.StatusCode).To(Equal(401))
		Expect(bodyOf(rejected)).To(ContainSubstring("invalid_client"))
		exchange.Del("client_assertion")
		exchange.Del("client_assertion_type")
		pair := pairFrom(post(h, ts.URL, "/auth/token", exchange))
		Expect(pair.Refresh).NotTo(BeEmpty())
		unsupported := refreshFields(id, pair.Refresh)
		unsupported.Set("grant_type", "urn:ietf:params:oauth:grant-type:jwt-bearer")
		rejected = post(h, ts.URL, "/auth/token", unsupported)
		Expect(rejected.StatusCode).To(Equal(400))
		Expect(bodyOf(rejected)).To(ContainSubstring("unsupported_grant_type"))
		rotated := pairFrom(post(h, ts.URL, "/auth/token", refreshFields(id, pair.Refresh)))
		Expect(rotated.Refresh).NotTo(Equal(pair.Refresh))
		Expect(hits.Load()).To(Equal(int32(1)))
		for _, path := range []string{"/wrong-id", "/wrong-type", "/huge", "/broken", "/redirect"} {
			q.Set("client_id", "https://metadata.fixture.test"+path)
			response := request(h, "GET", ts.URL+"/auth/authorize?"+q.Encode(), "", "")
			Expect(response.StatusCode).To(Equal(400), path)
			Expect(bodyOf(response)).To(ContainSubstring("invalid_client"))
		}
		Expect(hits.Load()).To(Equal(int32(6)))
		Expect(expireRows(ctx, db, &cimdCacheEntry{}, nil)).To(Succeed())
		q.Set("client_id", id)
		_ = startLogin(h, ts.URL, q)
		Expect(hits.Load()).To(Equal(int32(7)))
		actual := newMetadataClient(nil, net.DefaultResolver)
		svc.metadata.http.Transport = actual.http.Transport
		q.Set("client_id", "https://127.0.0.1/local-metadata")
		Expect(request(h, "GET", ts.URL+"/auth/authorize?"+q.Encode(), "", "").StatusCode).To(Equal(400))
	})
})
