package main

import (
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

const fixtureBridge = "synthetic-upstream-auth-token-000000001"

var _ = Describe("shared authorization database", func() {
	It("isolates resources and shares an issuer and resource across replicas", func(ctx SpecContext) {
		legacy := integrationDB(ctx)
		models := append([]any{&schemaLock{}, &storageMode{}}, initialModels...)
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
		env["DATABASE_SHARED"] = "true"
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
		_, err = openStore(ctx, env["DATABASE_URL"])
		Expect(err).To(MatchError("database mode does not match DATABASE_SHARED"))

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

	It("forwards only an explicitly supplied business key and attaches the private upstream credential", func(ctx SpecContext) {
		const businessKey = "synthetic-business-key"
		db := integrationDB(ctx)
		calls := make(chan http.Header, 4)
		upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			calls <- r.Header.Clone()
			w.Header().Set(upstreamHeader, fixtureBridge)
			if r.Header.Get("Authorization") != "Bearer "+businessKey {
				w.Header().Set("WWW-Authenticate", "Bearer")
				w.WriteHeader(http.StatusUnauthorized)
				return
			}
			w.Header().Set("Mcp-Session-Id", "fixture-session")
			w.WriteHeader(http.StatusAccepted)
		}))
		DeferCleanup(upstream.Close)
		env := envFixture()
		env["UPSTREAM_URL"] = upstream.URL + "/mcp"
		env["UPSTREAM_AUTH_TOKEN"] = fixtureBridge
		cfg, err := loadConfig(lookup(env))
		Expect(err).NotTo(HaveOccurred())
		ts, client := site(newServer(cfg, db))
		valid := request(client, "GET", ts.URL+"/mcp", "", "", apiKeyHeader, businessKey, upstreamHeader, "spoof", principalHeader, "spoof", grantHeader, randomValue())
		Expect(valid.StatusCode).To(Equal(http.StatusAccepted))
		Expect(valid.Header.Get(upstreamHeader)).To(BeEmpty())
		Expect(valid.Header.Get("Mcp-Session-Id")).To(Equal("fixture-session"))
		Expect(valid.Body.Close()).To(Succeed())
		var headers http.Header
		Eventually(calls).Should(Receive(&headers))
		Expect(headers.Get(upstreamHeader)).To(Equal(fixtureBridge))
		Expect(headers.Get("Authorization")).To(Equal("Bearer " + businessKey))
		Expect(headers.Get(apiKeyHeader)).To(BeEmpty())
		Expect(headers.Get(principalHeader)).To(BeEmpty())
		Expect(headers.Get(grantHeader)).To(BeEmpty())

		invalid := request(client, "GET", ts.URL+"/mcp", "", "", apiKeyHeader, "wrong")
		Expect(invalid.StatusCode).To(Equal(http.StatusUnauthorized))
		Expect(invalid.Header.Get("WWW-Authenticate")).To(ContainSubstring("resource_metadata="))
		Expect(invalid.Body.Close()).To(Succeed())
		Eventually(calls).Should(Receive())
		for _, rejected := range []*http.Response{
			request(client, "GET", ts.URL+"/mcp", "", "", "Authorization", "Bearer "+businessKey),
			request(client, "GET", ts.URL+"/mcp", "", "", upstreamHeader, fixtureBridge, principalHeader, "local:admin", grantHeader, randomValue()),
			request(client, "GET", ts.URL+"/mcp", "", "", "Authorization", "Bearer "+randomValue(), apiKeyHeader, businessKey),
		} {
			Expect(rejected.StatusCode).To(BeElementOf(http.StatusUnauthorized, http.StatusBadRequest))
			Expect(rejected.Body.Close()).To(Succeed())
		}
		Consistently(calls).ShouldNot(Receive())

		env["UPSTREAM_AUTH_TOKEN"] = strings.Repeat("x", 31)
		_, err = loadConfig(lookup(env))
		Expect(err).To(HaveOccurred())
		env["UPSTREAM_AUTH_TOKEN"] = fixtureBridge
		env["UPSTREAM_URL"] = "http://service.example/mcp"
		_, err = loadConfig(lookup(env))
		Expect(err).To(HaveOccurred())
	})
})

func serviceClient(id string) client {
	return client{id: id, name: "Synthetic", method: "none", redirects: []string{fixtureRedirect}, refresh: true}
}
