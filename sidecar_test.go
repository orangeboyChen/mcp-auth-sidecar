package main

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"net/http/cookiejar"
	"net/http/httptest"
	"net/url"
	"os"
	"regexp"
	"strings"
	"sync"
	"testing"
	"time"

	. "github.com/onsi/ginkgo/v2"
	. "github.com/onsi/gomega"
	"gorm.io/gorm"
)

func TestSidecar(t *testing.T) {
	RegisterFailHandler(Fail)
	RunSpecs(t, "MCP Authorization Sidecar")
}

const (
	fixturePassword = "Example local password with sufficient length"
	fixtureStatic   = "synthetic-static-bearer-token-000000000001"
	fixtureRedirect = "http://127.0.0.1:40901/oauth/callback?source=fixture"
	fixtureIssuer   = "https://sidecar.example.test/auth"
	fixtureResource = "https://sidecar.example.test/mcp"
)

var fixtureHash string

var _ = BeforeSuite(func() {
	var out bytes.Buffer
	Expect(hashPassword(strings.NewReader(fixturePassword+"\n"), &out)).To(Succeed())
	fixtureHash = strings.TrimSpace(out.String())
})

func envFixture() map[string]string {
	return map[string]string{
		"DATABASE_URL": "postgres://test.invalid/test?sslmode=disable",
		"ISSUER_URL":   fixtureIssuer, "RESOURCE_URL": fixtureResource, "ADMIN_PASSWORD_HASH": fixtureHash,
	}
}

func lookup(env map[string]string) func(string) string {
	return func(k string) string { return env[k] }
}

func openStore(ctx context.Context, dsn string) (*store, error) {
	return openConfiguredStore(ctx, config{database: dsn, issuer: fixtureIssuer, resource: fixtureResource})
}

func integrationDB(ctx context.Context) *store {
	dsn := os.Getenv("TEST_DATABASE_URL")
	if dsn == "" {
		Skip("Set TEST_DATABASE_URL to a dedicated PostgreSQL test database")
	}
	db, err := openStore(ctx, dsn)
	Expect(err).NotTo(HaveOccurred())
	DeferCleanup(db.close)
	cleanup := db.orm.WithContext(ctx).Session(&gorm.Session{AllowGlobalUpdate: true})
	for i := len(initialModels) - 1; i >= 0; i-- {
		Expect(cleanup.Delete(initialModels[i]).Error).To(Succeed())
	}
	return db
}

func expireRows(ctx context.Context, db *store, model any, filter map[string]any) error {
	return db.orm.WithContext(ctx).Session(&gorm.Session{AllowGlobalUpdate: len(filter) == 0}).
		Model(model).Where(filter).Update("expires_at", time.Now().Add(-time.Minute)).Error
}

func fixtureConfig(upstream string) config {
	env := envFixture()
	env["UPSTREAM_URL"] = upstream
	cfg, err := loadConfig(lookup(env))
	Expect(err).NotTo(HaveOccurred())
	return cfg
}

func site(s *server) (*httptest.Server, *http.Client) {
	ts := httptest.NewTLSServer(s)
	DeferCleanup(ts.Close)
	jar, err := cookiejar.New(nil)
	Expect(err).NotTo(HaveOccurred())
	h := ts.Client()
	h.Timeout = 8 * time.Second
	h.Jar = jar
	h.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	return ts, h
}

func request(h *http.Client, verb, raw, content, body string, headers ...string) *http.Response {
	req, err := http.NewRequest(verb, raw, strings.NewReader(body))
	Expect(err).NotTo(HaveOccurred())
	if content != "" {
		req.Header.Set("Content-Type", content)
	}
	for i := 0; i < len(headers); i += 2 {
		req.Header.Add(headers[i], headers[i+1])
	}
	response, err := h.Do(req)
	Expect(err).NotTo(HaveOccurred())
	DeferCleanup(response.Body.Close)
	return response
}

func bodyOf(response *http.Response) string {
	body, err := io.ReadAll(response.Body)
	response.Body.Close()
	Expect(err).NotTo(HaveOccurred())
	return string(body)
}

func post(h *http.Client, base, endpoint string, f url.Values, headers ...string) *http.Response {
	return request(h, "POST", base+endpoint, "application/x-www-form-urlencoded", f.Encode(), headers...)
}

func registerFixture(h *http.Client, base, method string) (string, string) {
	data, err := json.Marshal(clientMetadata{Name: "Synthetic OAuth client", Method: method,
		Redirects: []string{fixtureRedirect}, Grants: grantTypes(true)})
	Expect(err).NotTo(HaveOccurred())
	response := request(h, "POST", base+"/auth/register", "application/json", string(data))
	Expect(response.StatusCode).To(Equal(201), func() string { return response.Status })
	var result struct {
		ID     string `json:"client_id"`
		Secret string `json:"client_secret"`
	}
	Expect(json.Unmarshal([]byte(bodyOf(response)), &result)).To(Succeed())
	Expect(result.ID).To(MatchRegexp(opaqueValue.String()))
	return result.ID, result.Secret
}

func authorizeFields(id, verifier string) url.Values {
	return url.Values{"client_id": {id}, "redirect_uri": {fixtureRedirect}, "resource": {fixtureResource},
		"response_type": {"code"}, "code_challenge_method": {"S256"}, "code_challenge": {challenge(verifier)},
		"state": {"state with + symbols & characters"}, "scope": {scope}}
}

var sessionField = regexp.MustCompile(`name="session" value="([a-zA-Z0-9_-]{43})"`)

func startLogin(h *http.Client, base string, fields url.Values) string {
	response := request(h, "GET", base+"/auth/authorize?"+fields.Encode(), "", "")
	Expect(response.StatusCode).To(Equal(200))
	content := bodyOf(response)
	Expect(content).To(ContainSubstring("Redirect host"))
	Expect(content).To(ContainSubstring("127.0.0.1:40901"))
	Expect(response.Header.Get("Content-Security-Policy")).To(And(
		ContainSubstring("default-src 'none'"), ContainSubstring("frame-ancestors 'none'"),
		ContainSubstring("base-uri 'none'"), Not(ContainSubstring("form-action")),
	))
	Expect(response.Header.Get("Referrer-Policy")).To(Equal("strict-origin"))
	Expect(response.Cookies()).To(HaveLen(1))
	Expect(response.Cookies()[0].Secure).To(BeTrue())
	Expect(response.Cookies()[0].HttpOnly).To(BeTrue())
	match := sessionField.FindStringSubmatch(content)
	Expect(match).To(HaveLen(2))
	return match[1]
}

func localForm(session string) url.Values {
	return url.Values{"session": {session}, "username": {"admin"}, "password": {fixturePassword}, "action": {"allow"}}
}

func approve(h *http.Client, base, session string) *url.URL {
	response := post(h, base, "/auth/login", localForm(session), "Origin", "https://sidecar.example.test")
	Expect(response.StatusCode).To(Equal(303))
	Expect(response.Header.Get("Referrer-Policy")).To(Equal("no-referrer"))
	target, err := response.Location()
	Expect(err).NotTo(HaveOccurred())
	Expect(target.Query().Get("iss")).To(Equal(fixtureIssuer))
	Expect(target.Query().Get("state")).To(Equal("state with + symbols & characters"))
	Expect(target.Query().Get("source")).To(Equal("fixture"))
	return target
}

func exchangeFields(id, verifier, code string) url.Values {
	return url.Values{"grant_type": {"authorization_code"}, "client_id": {id},
		"resource": {fixtureResource}, "code": {code}, "code_verifier": {verifier}, "redirect_uri": {fixtureRedirect}}
}

func refreshFields(id, token string) url.Values {
	return url.Values{"grant_type": {"refresh_token"}, "client_id": {id}, "resource": {fixtureResource}, "refresh_token": {token}}
}

func pairFrom(response *http.Response) tokenPair {
	Expect(response.StatusCode).To(Equal(200))
	Expect(response.Header.Get("Cache-Control")).To(Equal("no-store"))
	var pair tokenPair
	Expect(json.Unmarshal([]byte(bodyOf(response)), &pair)).To(Succeed())
	Expect(pair.Access).To(MatchRegexp(opaqueValue.String()))
	Expect(pair.Scope).To(Equal(scope))
	Expect(pair.ExpiresIn).To(BeNumerically(">", 0))
	return pair
}

var _ = Describe("the HTTP OAuth sidecar with PostgreSQL", func() {
	var db *store
	var cfg config
	var ctx context.Context
	BeforeEach(func() {
		var cancel context.CancelFunc
		ctx, cancel = context.WithTimeout(context.Background(), 30*time.Second)
		DeferCleanup(cancel)
		db = integrationDB(ctx)
		cfg = fixtureConfig("")
	})

	It("protects Streamable HTTP, forwards session/version headers and streams SSE before upstream completion", func() {
		canceled := make(chan struct{})
		upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			defer GinkgoRecover()
			Expect(r.URL.Path).To(Equal("/rpc"))
			Expect(r.Header.Get("Authorization")).To(BeEmpty())
			Expect(r.Header.Get("Cookie")).To(BeEmpty())
			Expect(r.Header.Get("X-Forwarded-For")).To(BeEmpty())
			Expect(r.Header.Get("X-Forwarded-Host")).To(BeEmpty())
			Expect(r.Header.Get("Forwarded")).To(BeEmpty())
			Expect(r.Header.Get("Proxy-Authorization")).To(BeEmpty())
			Expect(r.Header.Get(principalHeader)).To(BeEmpty())
			Expect(r.Header.Get(grantHeader)).To(BeEmpty())
			Expect(r.Header.Get("Mcp-Protocol-Version")).To(Equal("2026-07-28"))
			w.Header().Set("Set-Cookie", "upstream=value")
			w.Header().Set("Mcp-Session-Id", "synthetic-session")
			switch r.Method {
			case "POST":
				body, err := io.ReadAll(r.Body)
				Expect(err).NotTo(HaveOccurred())
				Expect(string(body)).To(Equal(`{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"example"}}`))
				Expect(r.URL.RawQuery).To(Equal("flag=a%2Fb"))
				w.Header().Set("Content-Type", "application/json")
				_, _ = io.WriteString(w, `{"jsonrpc":"2.0","id":1,"result":{"ok":true}}`)
			case "GET":
				Expect(r.Header.Get("Mcp-Session-Id")).To(Equal("synthetic-session"))
				Expect(r.Header.Get("Last-Event-Id")).To(Equal("last"))
				w.Header().Set("Content-Type", "text/event-stream")
				_, _ = io.WriteString(w, "data: first event\n\n")
				w.(http.Flusher).Flush()
				<-r.Context().Done()
				close(canceled)
			case "DELETE":
				Expect(r.Header.Get("Mcp-Session-Id")).To(Equal("synthetic-session"))
				w.WriteHeader(http.StatusNoContent)
			}
		}))
		DeferCleanup(upstream.Close)
		cfg = fixtureConfig(upstream.URL + "/rpc")
		ts, h := site(newServer(cfg, db))
		response := request(h, "GET", ts.URL+"/mcp", "", "")
		Expect(response.StatusCode).To(Equal(401))
		Expect(response.Header.Get("WWW-Authenticate")).To(ContainSubstring(fixtureResource[:len(fixtureResource)-4] + "/.well-known/oauth-protected-resource/mcp"))
		Expect(bodyOf(response)).To(ContainSubstring("Unauthorized"))
		Expect(request(h, "GET", ts.URL+"/healthz", "", "").StatusCode).To(Equal(204))
		Expect(request(h, "GET", ts.URL+"/readyz", "", "").StatusCode).To(Equal(204))
		metadata := request(h, "GET", ts.URL+"/.well-known/oauth-protected-resource/mcp", "", "")
		Expect(bodyOf(metadata)).To(ContainSubstring(fixtureResource))
		serverMetadata := request(h, "GET", ts.URL+"/.well-known/oauth-authorization-server/auth", "", "")
		Expect(bodyOf(serverMetadata)).To(And(ContainSubstring(fixtureIssuer+"/register"), ContainSubstring("S256"), ContainSubstring("authorization_response_iss_parameter_supported")))
		id, _ := registerFixture(h, ts.URL, "none")
		verifier := randomValue()
		sid := startLogin(h, ts.URL, authorizeFields(id, verifier))
		code := approve(h, ts.URL, sid).Query().Get("code")

		other, err := openStore(ctx, os.Getenv("TEST_DATABASE_URL"))
		Expect(err).NotTo(HaveOccurred())
		DeferCleanup(other.close)
		otherServer := newServer(cfg, other)
		replica, peer := site(otherServer)
		fields := exchangeFields(id, verifier, code)
		fields.Del("redirect_uri") // OAuth 2.1 uses PKCE without this parameter at the token endpoint.
		pair := pairFrom(post(peer, replica.URL, "/auth/token", fields))
		bearer := "Bearer " + pair.Access
		input := `{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"example"}}`
		response = request(h, "POST", ts.URL+"/mcp?flag=a%2Fb", "application/json", input,
			"Authorization", bearer, "Cookie", "private=yes", "X-Forwarded-For", "192.0.2.5",
			"X-Forwarded-Host", "elsewhere", "Forwarded", "host=elsewhere", "Proxy-Authorization", "Basic dGVzdA==",
			principalHeader, "untrusted", grantHeader, randomValue(),
			"Mcp-Protocol-Version", "2026-07-28")
		Expect(response.Header.Get("Mcp-Session-Id")).To(Equal("synthetic-session"))
		Expect(response.Header.Get("Set-Cookie")).To(BeEmpty())
		Expect(bodyOf(response)).To(Equal(`{"jsonrpc":"2.0","id":1,"result":{"ok":true}}`))

		streamCtx, cancel := context.WithCancel(ctx)
		DeferCleanup(cancel)
		stream, err := http.NewRequestWithContext(streamCtx, "GET", replica.URL+"/mcp", nil)
		Expect(err).NotTo(HaveOccurred())
		stream.Header.Set("Accept", "text/event-stream")
		stream.Header.Set("Authorization", bearer)
		stream.Header.Set("Mcp-Protocol-Version", "2026-07-28")
		stream.Header.Set("Mcp-Session-Id", "synthetic-session")
		stream.Header.Set("Last-Event-ID", "last")
		response, err = peer.Do(stream)
		Expect(err).NotTo(HaveOccurred())
		first, err := bufio.NewReader(response.Body).ReadString('\n')
		Expect(err).NotTo(HaveOccurred())
		Expect(first).To(Equal("data: first event\n"))
		cancel()
		response.Body.Close()
		Eventually(canceled).Should(BeClosed())
		response = request(peer, "DELETE", replica.URL+"/mcp", "", "", "Authorization", bearer,
			"Mcp-Protocol-Version", "2026-07-28", "Mcp-Session-Id", "synthetic-session")
		Expect(response.StatusCode).To(Equal(204))
	})

	It("preserves trailing-slash resource and upstream paths with an explicit default HTTPS port", func() {
		upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			defer GinkgoRecover()
			Expect(r.URL.Path).To(Equal("/rpc/"))
			w.WriteHeader(http.StatusAccepted)
		}))
		DeferCleanup(upstream.Close)
		env := envFixture()
		env["ISSUER_URL"] = "https://sidecar.example.test:443/auth"
		env["RESOURCE_URL"] = "https://sidecar.example.test:443/mcp/"
		env["UPSTREAM_URL"] = upstream.URL + "/rpc/"
		cfg, err := loadConfig(lookup(env))
		Expect(err).NotTo(HaveOccurred())
		ts, h := site(newServer(cfg, db))
		Expect(request(h, "GET", ts.URL+"/mcp", "", "").StatusCode).To(Equal(404))
		challenge := request(h, "GET", ts.URL+"/mcp/", "", "")
		Expect(challenge.StatusCode).To(Equal(401))
		Expect(challenge.Header.Get("WWW-Authenticate")).To(ContainSubstring("https://sidecar.example.test:443/.well-known/oauth-protected-resource/mcp/"))
		metadata := request(h, "GET", ts.URL+"/.well-known/oauth-protected-resource/mcp/", "", "")
		Expect(bodyOf(metadata)).To(ContainSubstring(cfg.resource))

		id, _ := registerFixture(h, ts.URL, "none")
		verifier := randomValue()
		fields := authorizeFields(id, verifier)
		fields.Set("resource", cfg.resource)
		session := startLogin(h, ts.URL, fields)
		response := post(h, ts.URL, "/auth/login", localForm(session), "Origin", "https://sidecar.example.test")
		Expect(response.StatusCode).To(Equal(303))
		target, err := response.Location()
		Expect(err).NotTo(HaveOccurred())
		Expect(target.Query().Get("iss")).To(Equal(cfg.issuer))
		exchange := exchangeFields(id, verifier, target.Query().Get("code"))
		exchange.Set("resource", strings.TrimSuffix(cfg.resource, "/"))
		Expect(post(h, ts.URL, "/auth/token", exchange).StatusCode).To(Equal(400))
		exchange.Set("resource", cfg.resource)
		pair := pairFrom(post(h, ts.URL, "/auth/token", exchange))
		Expect(request(h, "GET", ts.URL+"/mcp/", "", "", "Authorization", "Bearer "+pair.Access,
			"Origin", "https://sidecar.example.test").StatusCode).To(Equal(202))
	})

	It("enforces browser binding, origin, session expiry, denial, and local login rate limits", func() {
		ts, h := site(newServer(cfg, db))
		id, _ := registerFixture(h, ts.URL, "none")
		q := authorizeFields(id, randomValue())
		sid := startLogin(h, ts.URL, q)
		Expect(post(h, ts.URL, "/auth/login", localForm(sid), "Origin", "https://elsewhere.test").StatusCode).To(Equal(403))
		noCookie := *h
		noCookie.Jar = nil
		Expect(post(&noCookie, ts.URL, "/auth/login", localForm(sid)).StatusCode).To(Equal(400))
		invalid := localForm(sid)
		invalid.Set("action", "unknown")
		Expect(post(h, ts.URL, "/auth/login", invalid).StatusCode).To(Equal(400))
		invalid.Set("action", "allow")
		invalid.Set("password", "incorrect fixture password")
		response := post(h, ts.URL, "/auth/login", invalid)
		Expect(response.StatusCode).To(Equal(401))
		Expect(bodyOf(response)).To(ContainSubstring("password was incorrect"))
		invalid.Set("password", "")
		for range 5 {
			Expect(post(h, ts.URL, "/auth/login", invalid).StatusCode).To(Equal(401))
		}
		response = post(h, ts.URL, "/auth/login", localForm(sid), "X-Forwarded-For", "203.0.113.10")
		Expect(response.StatusCode).To(Equal(429))
		Expect(response.Header.Get("Retry-After")).To(Equal("60"))

		denial := localForm(sid)
		denial.Set("action", "deny")
		response = post(h, ts.URL, "/auth/login", denial)
		Expect(response.StatusCode).To(Equal(303))
		target, err := response.Location()
		Expect(err).NotTo(HaveOccurred())
		Expect(target.Query().Get("error")).To(Equal("access_denied"))
		Expect(target.Query().Get("iss")).To(Equal(fixtureIssuer))
		Expect(target.Query().Get("state")).To(Equal(q.Get("state")))
		Expect(post(h, ts.URL, "/auth/login", localForm(sid)).StatusCode).To(Equal(400))
		expired := startLogin(h, ts.URL, q)
		Expect(expireRows(ctx, db, &browserSessionRow{}, map[string]any{"id": digest(expired)})).To(Succeed())
		Expect(post(h, ts.URL, "/auth/login", localForm(expired)).StatusCode).To(Equal(400))
	})

	It("continues browser consent, token exchange, and proxying after sidecar instances restart", func() {
		upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(202) }))
		DeferCleanup(upstream.Close)
		cfg = fixtureConfig(upstream.URL)
		first, browser := site(newServer(cfg, db))
		id, _ := registerFixture(browser, first.URL, "none")
		verifier := randomValue()
		sid := startLogin(browser, first.URL, authorizeFields(id, verifier))
		first.Close()
		db.close()

		restored, err := openStore(ctx, os.Getenv("TEST_DATABASE_URL"))
		Expect(err).NotTo(HaveOccurred())
		DeferCleanup(restored.close)
		second, continued := site(newServer(cfg, restored))
		continued.Jar = browser.Jar
		code := approve(continued, second.URL, sid).Query().Get("code")
		pair := pairFrom(post(continued, second.URL, "/auth/token", exchangeFields(id, verifier, code)))
		second.Close()
		restored.close()

		recovered, err := openStore(ctx, os.Getenv("TEST_DATABASE_URL"))
		Expect(err).NotTo(HaveOccurred())
		DeferCleanup(recovered.close)
		third, resource := site(newServer(cfg, recovered))
		Expect(request(resource, "GET", third.URL+"/mcp", "", "", "Authorization", "Bearer "+pair.Access).StatusCode).To(Equal(202))
		Expect(pairFrom(post(resource, third.URL, "/auth/token", refreshFields(id, pair.Refresh))).Refresh).NotTo(Equal(pair.Refresh))
	})

	It("validates authorization inputs without redirecting to an untrusted URI", func() {
		ts, h := site(newServer(cfg, db))
		id, _ := registerFixture(h, ts.URL, "none")
		for _, tt := range []struct{ param, value, message string }{
			{"state", "bad\r", "invalid_request"}, {"state", "", "invalid_request"}, {"response_type", "token", "unsupported_response_type"},
			{"resource", "https://elsewhere.test/mcp", "invalid_target"}, {"scope", "admin", "invalid_scope"},
			{"code_challenge_method", "plain", "invalid_request"}, {"code_challenge", "not-canonical", "invalid_request"},
			{"redirect_uri", "https://elsewhere.test/callback", "invalid_request"},
			{"redirect_uri", "https://example.test/callback?code=preexisting", "invalid_request"},
			{"client_id", "foo", "invalid_client"}, {"client_id", randomValue(), "invalid_client"},
		} {
			q := authorizeFields(id, randomValue())
			q.Set(tt.param, tt.value)
			response := request(h, "GET", ts.URL+"/auth/authorize?"+q.Encode(), "", "")
			Expect(response.StatusCode).To(Equal(400), tt.param)
			Expect(response.Header.Get("Location")).To(BeEmpty())
			Expect(bodyOf(response)).To(ContainSubstring(tt.message))
		}
		q := authorizeFields(id, randomValue())
		q.Add("state", "duplicate")
		Expect(request(h, "GET", ts.URL+"/auth/authorize?"+q.Encode(), "", "").StatusCode).To(Equal(400))
		q.Del("state")
		q.Del("redirect_uri")
		q.Set("resource", "HTTPS://SIDECAR.EXAMPLE.TEST/mcp")
		Expect(startLogin(h, ts.URL, q)).NotTo(BeEmpty())
	})

	It("rejects incorrect token binding and revokes only after a correctly bound code replay", func() {
		ts, h := site(newServer(cfg, db))
		id, _ := registerFixture(h, ts.URL, "none")
		wrongID, _ := registerFixture(h, ts.URL, "none")
		verifier := randomValue()
		code := approve(h, ts.URL, startLogin(h, ts.URL, authorizeFields(id, verifier))).Query().Get("code")
		for _, tt := range []struct{ param, value, message string }{
			{"client_id", wrongID, "invalid_grant"}, {"code_verifier", randomValue(), "invalid_grant"},
			{"code_verifier", "bad", "invalid_request"}, {"redirect_uri", "https://elsewhere.test/callback", "invalid_grant"},
			{"resource", "https://elsewhere.test/mcp", "invalid_target"}, {"grant_type", "password", "unsupported_grant_type"},
		} {
			fields := exchangeFields(id, verifier, code)
			fields.Set(tt.param, tt.value)
			response := post(h, ts.URL, "/auth/token", fields)
			Expect(response.StatusCode).To(Equal(400))
			Expect(bodyOf(response)).To(ContainSubstring(tt.message))
		}
		pair := pairFrom(post(h, ts.URL, "/auth/token", exchangeFields(id, verifier, code)))
		valid, err := db.accessGrant(ctx, pair.Access, cfg.issuer, cfg.resource)
		Expect(err).NotTo(HaveOccurred())
		Expect(valid.ID).NotTo(BeEmpty())
		for _, binding := range [][2]string{{cfg.issuer, "https://elsewhere.test/mcp"}, {"https://elsewhere.test", cfg.resource}} {
			valid, err := db.accessGrant(ctx, pair.Access, binding[0], binding[1])
			Expect(err).NotTo(HaveOccurred())
			Expect(valid.ID).To(BeEmpty())
		}
		response := post(h, ts.URL, "/auth/token", exchangeFields(id, randomValue(), code))
		Expect(bodyOf(response)).To(ContainSubstring("invalid_grant"))
		valid, err = db.accessGrant(ctx, pair.Access, cfg.issuer, cfg.resource)
		Expect(err).NotTo(HaveOccurred())
		Expect(valid.ID).NotTo(BeEmpty())
		response = post(h, ts.URL, "/auth/token", exchangeFields(id, verifier, code))
		Expect(response.StatusCode).To(Equal(400))
		Expect(request(h, "GET", ts.URL+"/mcp", "", "", "Authorization", "Bearer "+pair.Access).StatusCode).To(Equal(401))
		response = post(h, ts.URL, "/auth/token", refreshFields(id, pair.Refresh))
		Expect(bodyOf(response)).To(ContainSubstring("invalid_grant"))
	})

	It("rotates refresh tokens across replicas with replay detection and supports revocation", func() {
		ts, h := site(newServer(cfg, db))
		replicaDB, err := openStore(ctx, os.Getenv("TEST_DATABASE_URL"))
		Expect(err).NotTo(HaveOccurred())
		DeferCleanup(replicaDB.close)
		replica, peer := site(newServer(cfg, replicaDB))
		id, _ := registerFixture(h, ts.URL, "none")
		wrongID, _ := registerFixture(h, ts.URL, "none")
		verifier := randomValue()
		redeem := func() tokenPair {
			code := approve(h, ts.URL, startLogin(h, ts.URL, authorizeFields(id, verifier))).Query().Get("code")
			return pairFrom(post(peer, replica.URL, "/auth/token", exchangeFields(id, verifier, code)))
		}
		initial := redeem()
		wrong := refreshFields(id, initial.Refresh)
		wrong.Set("scope", "other")
		Expect(bodyOf(post(h, ts.URL, "/auth/token", wrong))).To(ContainSubstring("invalid_scope"))
		wrong.Set("scope", scope)
		wrong.Set("resource", "https://wrong.test")
		Expect(bodyOf(post(h, ts.URL, "/auth/token", wrong))).To(ContainSubstring("invalid_target"))
		Expect(bodyOf(post(h, ts.URL, "/auth/token", refreshFields(wrongID, initial.Refresh)))).To(ContainSubstring("invalid_grant"))
		next := pairFrom(post(h, ts.URL, "/auth/token", refreshFields(id, initial.Refresh)))
		Expect(next.Refresh).NotTo(Equal(initial.Refresh))
		Expect(next.Access).NotTo(Equal(initial.Access))
		Expect(post(peer, replica.URL, "/auth/revoke", url.Values{"client_id": {wrongID}, "token": {next.Refresh}}).StatusCode).To(Equal(200))
		Expect(bodyOf(post(peer, replica.URL, "/auth/token", refreshFields(id, initial.Refresh)))).To(ContainSubstring("invalid_grant"))
		Expect(request(h, "GET", ts.URL+"/mcp", "", "", "Authorization", "Bearer "+next.Access).StatusCode).To(Equal(401))
		Expect(bodyOf(post(h, ts.URL, "/auth/token", refreshFields(id, next.Refresh)))).To(ContainSubstring("invalid_grant"))

		fresh := redeem()
		Expect(post(peer, replica.URL, "/auth/revoke", url.Values{"client_id": {id}, "token": {fresh.Access}, "token_type_hint": {"refresh_token"}}).StatusCode).To(Equal(200))
		Expect(request(h, "GET", ts.URL+"/mcp", "", "", "Authorization", "Bearer "+fresh.Access).StatusCode).To(Equal(401))
		rotated := pairFrom(post(h, ts.URL, "/auth/token", refreshFields(id, fresh.Refresh)))
		Expect(post(peer, replica.URL, "/auth/revoke", url.Values{"client_id": {id}, "token": {rotated.Refresh}}).StatusCode).To(Equal(200))
		Expect(request(h, "GET", ts.URL+"/mcp", "", "", "Authorization", "Bearer "+rotated.Access).StatusCode).To(Equal(401))
		Expect(post(h, ts.URL, "/auth/revoke", url.Values{"client_id": {id}, "token": {"unrecognized-token"}}).StatusCode).To(Equal(200))
		Expect(post(h, ts.URL, "/auth/revoke", url.Values{"client_id": {id}}).StatusCode).To(Equal(400))
	})

	It("serializes concurrent migrations, code consumption, and refresh rotation in PostgreSQL", func() {
		// Drop the fixture tables to exercise concurrent first boot on the dedicated test database.
		models := append([]any{&schemaLock{}}, initialModels...)
		Expect(db.orm.WithContext(ctx).Migrator().DropTable(models...)).To(Succeed())
		dsn := os.Getenv("TEST_DATABASE_URL")
		var replicas [2]*store
		var failures [2]error
		var wg sync.WaitGroup
		for i := range replicas {
			wg.Go(func() { replicas[i], failures[i] = openStore(ctx, dsn) })
		}
		wg.Wait()
		for i, db := range replicas {
			Expect(failures[i]).NotTo(HaveOccurred())
			DeferCleanup(db.close)
		}
		var allowed [2]bool
		for i, db := range replicas {
			wg.Go(func() { allowed[i], failures[i] = db.allow(ctx, "shared-fixture-bucket", 1) })
		}
		wg.Wait()
		Expect(failures).To(ConsistOf(nil, nil))
		Expect(allowed).To(ConsistOf(true, false))
		expired := time.Now().Add(-2 * time.Minute)
		Expect(replicas[0].orm.WithContext(ctx).Model(&rateLimit{Bucket: replicas[0].namespace + "shared-fixture-bucket"}).
			Update("window_start", expired).Error).To(Succeed())
		reset, err := replicas[1].allow(ctx, "shared-fixture-bucket", 1)
		Expect(err).NotTo(HaveOccurred())
		Expect(reset).To(BeTrue())

		makeCode := func() string {
			sid := browserSession{id: randomValue(), browser: randomValue(), issuer: cfg.issuer, resource: cfg.resource,
				client: "fixture", name: "fixture", redirect: fixtureRedirect, challenge: challenge("proof"), refresh: true}
			Expect(replicas[0].startSession(ctx, sid)).To(Succeed())
			code := randomValue()
			Expect(replicas[1].finishSession(ctx, sid, "local:fixture", code)).To(Succeed())
			return code
		}
		code := makeCode()
		var pairs [2]tokenPair
		for i, db := range replicas {
			wg.Go(func() {
				pairs[i], failures[i] = db.redeemCode(ctx, code, "fixture", cfg.issuer, cfg.resource, fixtureRedirect, challenge("proof"), cfg.refresh)
			})
		}
		wg.Wait()
		Expect(failures).To(ConsistOf(nil, MatchError(errGrant)))
		access := pairs[0].Access + pairs[1].Access
		valid, err := replicas[0].accessGrant(ctx, access, cfg.issuer, cfg.resource)
		Expect(err).NotTo(HaveOccurred())
		Expect(valid.ID).To(BeEmpty())
		initial, err := replicas[0].redeemCode(ctx, makeCode(), "fixture", cfg.issuer, cfg.resource, fixtureRedirect, challenge("proof"), cfg.refresh)
		Expect(err).NotTo(HaveOccurred())
		for i, db := range replicas {
			wg.Go(func() {
				pairs[i], failures[i] = db.rotate(ctx, initial.Refresh, "fixture", cfg.issuer, cfg.resource, cfg.refresh)
			})
		}
		wg.Wait()
		Expect(failures).To(ConsistOf(nil, MatchError(errGrant)))
		valid, err = replicas[1].accessGrant(ctx, pairs[0].Access+pairs[1].Access, cfg.issuer, cfg.resource)
		Expect(err).NotTo(HaveOccurred())
		Expect(valid.ID).To(BeEmpty())
	})

	It("expires authorization grants and cleans up persisted state", func() {
		session := browserSession{id: randomValue(), browser: randomValue(), issuer: cfg.issuer, resource: cfg.resource,
			client: "fixture", name: "fixture", redirect: fixtureRedirect, challenge: challenge("proof"), refresh: true}
		Expect(db.startSession(ctx, session)).To(Succeed())
		code := randomValue()
		Expect(db.finishSession(ctx, session, "local:admin", code)).To(Succeed())
		Expect(db.finishSession(ctx, session, "local:admin", randomValue())).To(MatchError(errMissing))
		Expect(expireRows(ctx, db, &authorizationCode{}, nil)).To(Succeed())
		_, err := db.redeemCode(ctx, code, "fixture", cfg.issuer, cfg.resource, "", challenge("proof"), cfg.refresh)
		Expect(err).To(MatchError(errGrant))

		Expect(db.startSession(ctx, session)).To(Succeed())
		code = randomValue()
		Expect(db.finishSession(ctx, session, "local:admin", code)).To(Succeed())
		pair, err := db.redeemCode(ctx, code, "fixture", cfg.issuer, cfg.resource, "", challenge("proof"), cfg.refresh)
		Expect(err).NotTo(HaveOccurred())
		Expect(expireRows(ctx, db, &accessToken{}, nil)).To(Succeed())
		valid, err := db.accessGrant(ctx, pair.Access, cfg.issuer, cfg.resource)
		Expect(err).NotTo(HaveOccurred())
		Expect(valid.ID).To(BeEmpty())
		Expect(expireRows(ctx, db, &tokenFamily{}, nil)).To(Succeed())
		Expect(expireRows(ctx, db, &authorizationCode{}, nil)).To(Succeed())
		_, err = db.rotate(ctx, pair.Refresh, "fixture", cfg.issuer, cfg.resource, cfg.refresh)
		Expect(err).To(MatchError(errGrant))
		Expect(db.cleanup(ctx)).To(Succeed())
		for _, model := range []any{&tokenFamily{}, &authorizationCode{}, &accessToken{}, &refreshToken{}} {
			var count int64
			Expect(db.orm.WithContext(ctx).Model(model).Count(&count).Error).To(Succeed())
			Expect(count).To(BeZero())
		}
	})

	It("accepts an explicitly configured static token and fails closed during database failures", func() {
		upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			defer GinkgoRecover()
			Expect(r.Header.Get("Authorization")).To(BeEmpty())
			w.WriteHeader(202)
		}))
		DeferCleanup(upstream.Close)
		cfg = fixtureConfig(upstream.URL)
		disabled, h := site(newServer(cfg, db))
		Expect(request(h, "POST", disabled.URL+"/mcp", "application/json", "{}", "Authorization", "Bearer "+fixtureStatic).StatusCode).To(Equal(401))
		cfg.staticDigest = digestBytes(fixtureStatic)
		ts, h := site(newServer(cfg, db))
		header := []string{"Authorization", "bearer " + fixtureStatic}
		Expect(request(h, "POST", ts.URL+"/mcp", "application/json", "{}", header...).StatusCode).To(Equal(202))
		Expect(request(h, "GET", ts.URL+"/mcp", "", "", "Authorization", "Bearer "+fixtureStatic, "Authorization", "Bearer "+fixtureStatic).StatusCode).To(Equal(401))
		Expect(request(h, "GET", ts.URL+"/mcp", "", "", "Authorization", "Bearer invalid token").StatusCode).To(Equal(401))
		id, _ := registerFixture(h, ts.URL, "none")
		db.close()
		Expect(request(h, "GET", ts.URL+"/healthz", "", "").StatusCode).To(Equal(204))
		Expect(request(h, "GET", ts.URL+"/readyz", "", "").StatusCode).To(Equal(503))
		Expect(request(h, "GET", ts.URL+"/mcp", "", "", header...).StatusCode).To(Equal(503))
		Expect(request(h, "GET", ts.URL+"/mcp", "", "", "Authorization", "Bearer "+randomValue()).StatusCode).To(Equal(503))
		Expect(request(h, "GET", ts.URL+"/mcp", "", "").StatusCode).To(Equal(401))
		Expect(post(h, ts.URL, "/auth/token", refreshFields(id, randomValue())).StatusCode).To(Equal(503))
		Expect(request(h, "GET", ts.URL+"/auth/authorize?"+authorizeFields(id, randomValue()).Encode(), "", "").StatusCode).To(Equal(503))
	})

	It("enforces request bounds and protocol boundaries before proxying", func() {
		upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.URL.Query().Has("redirect") {
				http.Redirect(w, r, "https://untrusted.test/new", http.StatusTemporaryRedirect)
				return
			}
			w.WriteHeader(http.StatusNoContent)
		}))
		DeferCleanup(upstream.Close)
		cfg = fixtureConfig(upstream.URL)
		cfg.staticDigest = digestBytes(fixtureStatic)
		cfg.maxBody = 4
		ts, h := site(newServer(cfg, db))
		auth := []string{"Authorization", "Bearer " + fixtureStatic}
		Expect(request(h, "PUT", ts.URL+"/mcp", "", "", auth...).StatusCode).To(Equal(405))
		Expect(request(h, "GET", ts.URL+"/%6dcp", "", "", auth...).StatusCode).To(Equal(404))
		Expect(request(h, "GET", ts.URL+"/mcp?access_token=123", "", "", auth...).StatusCode).To(Equal(400))
		Expect(request(h, "GET", ts.URL+"/mcp?a=%xx", "", "", auth...).StatusCode).To(Equal(400))
		Expect(request(h, "GET", ts.URL+"/mcp", "", "", append(auth, "Upgrade", "websocket")...).StatusCode).To(Equal(400))
		Expect(request(h, "GET", ts.URL+"/mcp", "", "", append(auth, "Origin", "https://evil.test")...).StatusCode).To(Equal(403))
		Expect(request(h, "GET", ts.URL+"/mcp", "", "", append(auth, "Origin", "https://sidecar.example.test")...).StatusCode).To(Equal(204))
		Expect(request(h, "POST", ts.URL+"/mcp", "application/json", "12345", auth...).StatusCode).To(Equal(413))
		req, err := http.NewRequest("POST", ts.URL+"/mcp", io.NopCloser(strings.NewReader("12345")))
		Expect(err).NotTo(HaveOccurred())
		req.Header.Set("Authorization", auth[1])
		response, err := h.Do(req)
		Expect(err).NotTo(HaveOccurred())
		response.Body.Close()
		Expect(response.StatusCode).To(Equal(413))
		response = request(h, "GET", ts.URL+"/mcp?redirect=1", "", "", auth...)
		Expect(response.StatusCode).To(Equal(502))
		Expect(response.Header.Get("Location")).To(BeEmpty())
		upstream.Close()
		Expect(request(h, "GET", ts.URL+"/mcp", "", "", auth...).StatusCode).To(Equal(502))
	})

	It("handles DCR confidential client authentication and allows disabling registration", func() {
		ts, h := site(newServer(cfg, db))
		for _, tt := range []struct{ content, body string }{{"text/plain", "{}"}, {"application/json", "["},
			{"application/json", `{"redirect_uris":["http://example.test/callback"]}`},
			{"application/json", `{"redirect_uris":["https://example.test/callback"],"scope":"root"}`},
			{"application/json", strings.Repeat("x", documentLimit+1)}} {
			Expect(request(h, "POST", ts.URL+"/auth/register", tt.content, tt.body).StatusCode).To(Equal(400))
		}
		for _, method := range []string{"", "client_secret_post"} {
			id, secret := registerFixture(h, ts.URL, method)
			Expect(secret).To(MatchRegexp(opaqueValue.String()))
			verifier := randomValue()
			code := approve(h, ts.URL, startLogin(h, ts.URL, authorizeFields(id, verifier))).Query().Get("code")
			fields := exchangeFields(id, verifier, code)
			Expect(post(h, ts.URL, "/auth/token", fields).StatusCode).To(Equal(401))
			if method == "" {
				req, err := http.NewRequest("POST", ts.URL+"/auth/token", strings.NewReader(fields.Encode()))
				Expect(err).NotTo(HaveOccurred())
				req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
				req.SetBasicAuth(id, "bad-credential")
				response, err := h.Do(req)
				Expect(err).NotTo(HaveOccurred())
				Expect(response.StatusCode).To(Equal(401))
				Expect(response.Header.Get("WWW-Authenticate")).To(ContainSubstring("Basic"))
				response.Body.Close()
				req, err = http.NewRequest("POST", ts.URL+"/auth/token", strings.NewReader(fields.Encode()))
				Expect(err).NotTo(HaveOccurred())
				req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
				req.SetBasicAuth(id, secret)
				response, err = h.Do(req)
				Expect(err).NotTo(HaveOccurred())
				_ = pairFrom(response)
			} else {
				fields.Set("client_secret", secret)
				_ = pairFrom(post(h, ts.URL, "/auth/token", fields))
			}
		}
		Expect(post(h, ts.URL, "/auth/token?x=y", url.Values{}).StatusCode).To(Equal(400))
		Expect(post(h, ts.URL, "/auth/token", url.Values{"client_id": {"a", "b"}}).StatusCode).To(Equal(400))
		Expect(post(h, ts.URL, "/auth/token", url.Values{}, "Authorization", "Basic ****").StatusCode).To(Equal(400))
		Expect(post(h, ts.URL, "/auth/token", url.Values{"client_secret": {"x"}}, "Authorization", "Basic YTpi").StatusCode).To(Equal(400))
		cfg.dcr = false
		off, client := site(newServer(cfg, db))
		Expect(request(client, "POST", off.URL+"/auth/register", "application/json", "{}").StatusCode).To(Equal(404))
		Expect(bodyOf(request(client, "GET", off.URL+"/.well-known/oauth-authorization-server/auth", "", ""))).NotTo(ContainSubstring("registration_endpoint"))
		Expect(request(client, "GET", off.URL+"/auth/oidc/callback", "", "").StatusCode).To(Equal(404))
		Expect(request(client, "POST", off.URL+"/auth/oidc/start", "", "").StatusCode).To(Equal(404))
	})

	It("starts the binary's HTTP lifecycle and reports database initialization failures without credentials", func() {
		env := envFixture()
		env["DATABASE_URL"] = os.Getenv("TEST_DATABASE_URL")
		listener, err := net.Listen("tcp", "127.0.0.1:0")
		Expect(err).NotTo(HaveOccurred())
		env["LISTEN_ADDR"] = listener.Addr().String()
		Expect(listener.Close()).To(Succeed())
		started, stop := context.WithCancel(ctx)
		DeferCleanup(stop)
		result := make(chan error, 1)
		go func() {
			result <- run(started, nil, lookup(env), strings.NewReader(""), io.Discard, log.New(io.Discard, "", 0))
		}()
		httpClient := &http.Client{Timeout: time.Second}
		Eventually(func() error {
			response, err := httpClient.Get("http://" + env["LISTEN_ADDR"] + "/readyz")
			if err != nil {
				return err
			}
			defer response.Body.Close()
			if response.StatusCode != 204 {
				return fmt.Errorf("readiness returned %d", response.StatusCode)
			}
			return nil
		}, 5*time.Second).Should(Succeed())
		stop()
		Eventually(result).Should(Receive(BeNil()))
		env["DATABASE_URL"] = "postgres://example.invalid/dummy?sslmode=prefer"
		Expect(run(ctx, nil, lookup(env), strings.NewReader(""), io.Discard, log.Default())).To(MatchError("database connection or migration failed"))

		var logs bytes.Buffer
		closed, err := openStore(ctx, os.Getenv("TEST_DATABASE_URL"))
		Expect(err).NotTo(HaveOccurred())
		closed.close()
		tickerCtx, cancel := context.WithTimeout(ctx, 30*time.Millisecond)
		defer cancel()
		maintain(tickerCtx, closed, log.New(&logs, "", 0), time.Millisecond)
		Expect(logs.String()).To(ContainSubstring("Expired OAuth state cleanup failed"))
	})
})
