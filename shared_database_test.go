package main

import (
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"strings"
	"sync"
	"time"

	. "github.com/onsi/ginkgo/v2"
	. "github.com/onsi/gomega"
	"gorm.io/gorm"
	"gorm.io/gorm/clause"
)

type unrelatedFixture struct {
	ID string
}

var _ = Describe("shared authorization database", func() {
	It("isolates resources and shares an issuer and resource across replicas", func(ctx SpecContext) {
		legacy := integrationDB(ctx)
		models := append([]any{&schemaLock{}}, initialModels...)
		migrator := legacy.orm.Migrator()
		Expect(migrator.DropTable(models...)).To(Succeed())
		DeferCleanup(func() { Expect(migrator.DropTable(models...)).To(Succeed()) })
		Expect(migrator.CreateTable(&unrelatedFixture{})).To(Succeed())
		DeferCleanup(func() { Expect(migrator.DropTable(&unrelatedFixture{})).To(Succeed()) })
		Expect(legacy.orm.Create(&unrelatedFixture{ID: "business-state"}).Error).To(Succeed())

		upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			w.WriteHeader(http.StatusNoContent)
		}))
		DeferCleanup(upstream.Close)
		env := envFixture()
		env["DATABASE_URL"] = os.Getenv("TEST_DATABASE_URL")
		env["UPSTREAM_URL"] = upstream.URL + "/mcp"
		env["UPSTREAM_GRANT_STATUS_TOKEN"] = fixtureGrantStatus
		a, err := loadConfig(lookup(env))
		Expect(err).NotTo(HaveOccurred())
		env["RESOURCE_URL"] = "https://other.example.test/mcp"
		b, err := loadConfig(lookup(env))
		Expect(err).NotTo(HaveOccurred())
		configs := []config{a, a, b}
		stores := make([]*store, len(configs))
		errs := make([]error, len(configs))
		var wg sync.WaitGroup
		for i, cfg := range configs {
			wg.Go(func() { stores[i], errs[i] = openConfiguredStore(ctx, cfg) })
		}
		wg.Wait()
		for i, db := range stores {
			Expect(errs[i]).NotTo(HaveOccurred())
			DeferCleanup(db.close)
		}

		first, replica, other := stores[0], stores[1], stores[2]
		one, client := site(newServer(a, first))
		two, peer := site(newServer(a, replica))
		otherSite, otherClient := site(newServer(b, other))
		id, _ := registerFixture(client, one.URL, "none")
		_, err = replica.client(ctx, id)
		Expect(err).NotTo(HaveOccurred())
		_, err = other.client(ctx, id)
		Expect(err).To(MatchError(errMissing))
		expectAllowed := func(db *store, want bool) {
			ok, err := db.allow(ctx, "same-peer", 1)
			Expect(err).NotTo(HaveOccurred())
			Expect(ok).To(Equal(want))
		}
		expectAllowed(first, true)
		expectAllowed(replica, false)
		expectAllowed(other, true)
		Expect(first.cacheDocument(ctx, "same-document", []byte("one"), 60)).To(Succeed())
		Expect(other.cacheDocument(ctx, "same-document", []byte("two"), 60)).To(Succeed())
		Expect(replica.cachedDocument(ctx, "same-document")).To(Equal([]byte("one")))
		Expect(other.cachedDocument(ctx, "same-document")).To(Equal([]byte("two")))

		verifier := randomValue()
		cookie := startLogin(client, one.URL, authorizeFields(id, verifier))
		code := approve(client, two.URL, cookie).Query().Get("code")
		fields := exchangeFields(id, verifier, code)
		fields.Set("resource", b.resource)
		// Even a locally registered client record with the same external
		// identifier at a different resource cannot redeem this code.
		Expect(other.putClient(ctx, serviceClient(id))).To(Succeed())
		Expect(bodyOf(post(otherClient, otherSite.URL, "/auth/token", fields))).To(ContainSubstring("invalid_grant"))
		fields.Set("resource", a.resource)
		pair := pairFrom(post(peer, two.URL, "/auth/token", fields))
		active, err := replica.accessGrant(ctx, pair.Access, a.issuer, a.resource)
		Expect(err).NotTo(HaveOccurred())
		Expect(active.ID).NotTo(BeEmpty())
		status := func(h *http.Client, endpoint string) *http.Response {
			return request(h, "POST", endpoint+grantStatusPath, "application/json",
				`{"grant_id":"`+active.ID+`"}`, "Authorization", "Bearer "+fixtureGrantStatus)
		}
		Expect(bodyOf(status(otherClient, otherSite.URL))).To(MatchJSON(`{"active":false}`))
		Expect(bodyOf(status(peer, two.URL))).To(ContainSubstring(`"active":true`))
		Expect(request(otherClient, "GET", otherSite.URL+"/mcp", "", "", "Authorization", "Bearer "+pair.Access).StatusCode).To(Equal(401))
		renew := refreshFields(id, pair.Refresh)
		renew.Set("resource", b.resource)
		Expect(bodyOf(post(otherClient, otherSite.URL, "/auth/token", renew))).To(ContainSubstring("invalid_grant"))
		wrongRevoke := url.Values{"client_id": {id}, "token": {pair.Refresh}}
		Expect(post(otherClient, otherSite.URL, "/auth/revoke", wrongRevoke).StatusCode).To(Equal(200))
		renew.Set("resource", a.resource)
		pair = pairFrom(post(peer, two.URL, "/auth/token", renew))

		// Cleanup from the other resource cannot remove even this resource's
		// expired rows, while its own replica can remove them.
		now := time.Now()
		Expect(expireRows(ctx, first, &accessToken{}, map[string]any{"token_hash": digest(pair.Access)})).To(Succeed())
		Expect(expireRows(ctx, first, &cimdCacheEntry{}, map[string]any{"id": first.namespace + "same-document"})).To(Succeed())
		Expect(first.orm.Model(&rateLimit{Bucket: first.namespace + "same-peer"}).Update("window_start", now.Add(-3*time.Minute)).Error).To(Succeed())
		Expect(other.cleanup(ctx)).To(Succeed())
		Expect(first.orm.Take(&accessToken{TokenHash: digest(pair.Access)}).Error).To(Succeed())
		Expect(first.orm.Take(&cimdCacheEntry{ID: first.namespace + "same-document"}).Error).To(Succeed())
		Expect(first.orm.Take(&rateLimit{Bucket: first.namespace + "same-peer"}).Error).To(Succeed())
		query := boundAccessTokens(replica.orm.Session(&gorm.Session{DryRun: true}),
			map[string]any{"issuer": a.issuer, "resource": a.resource}).
			Where(clause.Lte{Column: "expires_at", Value: now}).
			Delete(&accessToken{})
		Expect(query.Error).NotTo(HaveOccurred())
		Expect(query.Statement.SQL.String()).To(Equal(`DELETE FROM "access_tokens" WHERE "family" IN ((SELECT "id" FROM "token_families" WHERE "token_families"."issuer" = $1 AND "token_families"."resource" = $2)) AND "expires_at" <= $3`), "generated SQL: %s", query.Statement.SQL.String())
		Expect(query.Statement.Vars).To(Equal([]any{a.issuer, a.resource, now}))

		seedExpiredAccess := func(issuer, resource string) accessToken {
			family := tokenFamily{ID: randomValue(), ClientID: id, Issuer: issuer, Resource: resource,
				Subject: "local:fixture", ExpiresAt: now.Add(time.Hour)}
			Expect(first.orm.Create(&family).Error).To(Succeed())
			token := accessToken{TokenHash: digest(randomValue()), FamilyID: family.ID, ExpiresAt: now.Add(-time.Minute)}
			Expect(first.orm.Create(&token).Error).To(Succeed())
			return accessToken{TokenHash: token.TokenHash}
		}
		sameScope := seedExpiredAccess(a.issuer, a.resource)
		otherResource := seedExpiredAccess(a.issuer, b.resource)
		otherIssuer := seedExpiredAccess("https://other.example.test/auth", a.resource)
		live := accessToken{TokenHash: digest(randomValue()), FamilyID: active.ID, ExpiresAt: now.Add(time.Minute)}
		Expect(first.orm.Create(&live).Error).To(Succeed())

		Expect(replica.cleanup(ctx)).To(Succeed())
		Expect(first.orm.Take(&accessToken{TokenHash: digest(pair.Access)}).Error).To(MatchError(errMissing))
		Expect(first.orm.Take(&sameScope).Error).To(MatchError(errMissing))
		Expect(first.orm.Take(&otherResource).Error).To(Succeed())
		Expect(first.orm.Take(&otherIssuer).Error).To(Succeed())
		Expect(first.orm.Take(&accessToken{TokenHash: live.TokenHash}).Error).To(Succeed())
		Expect(first.orm.Take(&cimdCacheEntry{ID: first.namespace + "same-document"}).Error).To(MatchError(errMissing))
		Expect(first.orm.Take(&rateLimit{Bucket: first.namespace + "same-peer"}).Error).To(MatchError(errMissing))
		Expect(other.cachedDocument(ctx, "same-document")).To(Equal([]byte("two")))
		Expect(first.orm.Take(&unrelatedFixture{ID: "business-state"}).Error).To(Succeed())
		Expect(post(peer, two.URL, "/auth/revoke", url.Values{"client_id": {id}, "token": {pair.Refresh}}).StatusCode).To(Equal(200))
		Expect(bodyOf(status(client, one.URL))).To(MatchJSON(`{"active":false}`))
	})

	It("forwards OAuth and static Bearer MCP requests using the configured upstream key", func(ctx SpecContext) {
		const businessKey = "synthetic-business-key"
		db := integrationDB(ctx)
		const eventRequest = `{"jsonrpc":"2.0", "id":1, "method":"events/subscribe", "params":{"callbackUrl":"https://callback.example.test/events"}}`
		const toolRequest = `{"jsonrpc":"2.0", "id":2, "method":"tools/call", "params":{"name":"confirm_operation","arguments":{"confirmation_id":"fixture-input"}}}`
		const eventReply = `{"jsonrpc":"2.0","id":1,"result":{"subscriptionId":"fixture-subscription"}}`
		const toolReply = `{"jsonrpc":"2.0","id":2,"result":{"structuredContent":{"confirmation_id":"fixture-confirmation"}}}`
		type upstreamRequest struct {
			headers http.Header
			body    string
		}
		calls := make(chan upstreamRequest, 8)
		upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			body, err := io.ReadAll(r.Body)
			if err != nil {
				http.Error(w, "failed to read request", http.StatusBadRequest)
				return
			}
			calls <- upstreamRequest{headers: r.Header.Clone(), body: string(body)}
			if r.Header.Get("Authorization") != "Bearer "+businessKey {
				w.WriteHeader(http.StatusUnauthorized)
				return
			}
			w.Header().Set("Authorization", "Bearer "+businessKey)
			w.Header().Set("Mcp-Session-Id", "fixture-session")
			if r.Method == http.MethodGet {
				w.WriteHeader(http.StatusAccepted)
				return
			}
			w.Header().Set("Content-Type", "application/json")
			switch string(body) {
			case eventRequest:
				_, _ = io.WriteString(w, eventReply)
			case toolRequest:
				_, _ = io.WriteString(w, toolReply)
			default:
				w.WriteHeader(http.StatusBadRequest)
			}
		}))
		DeferCleanup(upstream.Close)
		env := envFixture()
		env["UPSTREAM_URL"] = upstream.URL + "/mcp"
		env["UPSTREAM_API_KEY"] = businessKey
		env["STATIC_BEARER_TOKEN"] = fixtureStatic
		cfg, err := loadConfig(lookup(env))
		Expect(err).NotTo(HaveOccurred())
		ts, client := site(newServer(cfg, db))
		id, _ := registerFixture(client, ts.URL, "none")
		verifier := randomValue()
		code := approve(client, ts.URL, startLogin(client, ts.URL, authorizeFields(id, verifier))).Query().Get("code")
		pair := pairFrom(post(client, ts.URL, "/auth/token", exchangeFields(id, verifier, code)))
		valid := request(client, "GET", ts.URL+"/mcp", "", "", "Authorization", "Bearer "+pair.Access,
			apiKeyHeader, "spoof", principalHeader, "spoof", grantHeader, randomValue())
		Expect(valid.StatusCode).To(Equal(http.StatusAccepted))
		Expect(valid.Header.Get("Authorization")).To(BeEmpty())
		Expect(valid.Header.Get("Mcp-Session-Id")).To(Equal("fixture-session"))
		Expect(valid.Body.Close()).To(Succeed())
		checkForwarded := func(body string) {
			var upstream upstreamRequest
			Eventually(calls).Should(Receive(&upstream))
			Expect(upstream.headers.Get("Authorization")).To(Equal("Bearer " + businessKey))
			Expect(upstream.headers.Get(apiKeyHeader)).To(BeEmpty())
			Expect(upstream.headers.Get(principalHeader)).To(BeEmpty())
			Expect(upstream.headers.Get(grantHeader)).To(BeEmpty())
			Expect(upstream.body).To(Equal(body))
		}
		checkForwarded("")

		for _, token := range []string{pair.Access, fixtureStatic} {
			for _, rpc := range []struct{ payload, reply string }{{eventRequest, eventReply}, {toolRequest, toolReply}} {
				response := request(client, "POST", ts.URL+"/mcp", "application/json", rpc.payload,
					"Authorization", "Bearer "+token, principalHeader, "spoof", grantHeader, randomValue())
				Expect(response.StatusCode).To(Equal(http.StatusOK))
				Expect(response.Header.Get("Mcp-Session-Id")).To(Equal("fixture-session"))
				Expect(bodyOf(response)).To(Equal(rpc.reply))
				checkForwarded(rpc.payload)
			}
		}
		Expect(post(client, ts.URL, "/auth/revoke", url.Values{"client_id": {id}, "token": {pair.Refresh}}).StatusCode).To(Equal(http.StatusOK))

		for _, rejected := range []*http.Response{
			request(client, "POST", ts.URL+"/mcp", "application/json", eventRequest, "Authorization", "Bearer "+pair.Access),
			request(client, "GET", ts.URL+"/mcp", "", "", "Authorization", "Bearer "+businessKey),
			request(client, "GET", ts.URL+"/mcp", "", "", apiKeyHeader, businessKey),
		} {
			Expect(rejected.StatusCode).To(Equal(http.StatusUnauthorized))
			Expect(rejected.Header.Get("WWW-Authenticate")).To(ContainSubstring("resource_metadata="))
			Expect(rejected.Body.Close()).To(Succeed())
		}
		Consistently(calls).ShouldNot(Receive())
		env["UPSTREAM_API_KEY"] = strings.Repeat("x", 513)
		_, err = loadConfig(lookup(env))
		Expect(err).To(HaveOccurred())
		env["UPSTREAM_API_KEY"] = businessKey
		env["UPSTREAM_URL"] = "http://service.example/mcp"
		_, err = loadConfig(lookup(env))
		Expect(err).To(HaveOccurred())
	})
})

func serviceClient(id string) client {
	return client{id: id, name: "Synthetic", method: "none", redirects: []string{fixtureRedirect}, refresh: true}
}
