package main

import (
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"

	. "github.com/onsi/ginkgo/v2"
	. "github.com/onsi/gomega"
)

const (
	principalHeader = "Mcp-Auth-Principal"
	grantHeader     = "Mcp-Auth-Grant-Id"
)

var _ = Describe("event RPC passthrough", func() {
	It("forwards event RPCs during OAuth rotation across sidecar replicas", func(ctx SpecContext) {
		db := integrationDB(ctx)
		type eventRPC struct{ method, params, result string }
		operations := []eventRPC{
			{"server/discover", `{}`, `{"capabilities":{"events":{}}}`},
			{"events/list", `{}`, `{"events":[{"name":"fixture.received"}]}`},
			{"events/subscribe", `{"event":"fixture.received"}`, `{"subscriptionId":"fixture-subscription"}`},
			{"events/unsubscribe", `{"subscriptionId":"fixture-subscription"}`, `{}`},
		}
		requests := make(map[string]string)
		results := make(map[string]string)
		for i, op := range operations {
			requests[op.method] = fmt.Sprintf("{ \"jsonrpc\": \"2.0\", \"id\": %d, \"method\": %q, \"params\": %s }\n", i+1, op.method, op.params)
			results[op.method] = fmt.Sprintf("{ \"jsonrpc\": \"2.0\", \"id\": %d, \"result\": %s }\n", i+1, op.result)
		}
		upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			defer GinkgoRecover()
			Expect(r.URL.Path).To(Equal("/event-rpc"))
			Expect(r.Header.Get("Authorization")).To(BeEmpty())
			Expect(r.Header.Get("Cookie")).To(BeEmpty())
			Expect(r.Header.Get("Mcp-Auth-Extra")).To(BeEmpty())
			Expect(r.Header.Get(principalHeader)).To(BeEmpty())
			Expect(r.Header.Get(grantHeader)).To(BeEmpty())
			if r.Method == http.MethodGet {
				w.WriteHeader(http.StatusNoContent)
				return
			}
			raw, err := io.ReadAll(r.Body)
			Expect(err).NotTo(HaveOccurred())
			var rpc struct{ Method string }
			Expect(json.Unmarshal(raw, &rpc)).To(Succeed())
			Expect(requests).To(HaveKey(rpc.Method))
			Expect(string(raw)).To(Equal(requests[rpc.Method]))
			Expect(r.Header.Get("Mcp-Protocol-Version")).To(Equal("2026-07-28"))
			w.Header().Set("Mcp-Session-Id", "fixture-event-session")
			w.Header().Set(principalHeader, "private-upstream-value")
			w.Header().Set("Content-Type", "application/json")
			_, _ = io.WriteString(w, results[rpc.Method])
		}))
		DeferCleanup(upstream.Close)

		cfg := fixtureConfig(upstream.URL + "/event-rpc")
		entry, client := site(newServer(cfg, db))
		replicaDB, err := openStore(ctx, os.Getenv("TEST_DATABASE_URL"))
		Expect(err).NotTo(HaveOccurred())
		DeferCleanup(replicaDB.close)
		second, peer := site(newServer(cfg, replicaDB))
		id, _ := registerFixture(client, entry.URL, "none")
		verifier := randomValue()
		code := approve(client, entry.URL, startLogin(client, entry.URL, authorizeFields(id, verifier))).Query().Get("code")
		pair := pairFrom(post(client, entry.URL, "/auth/token", exchangeFields(id, verifier, code)))
		for i, op := range operations {
			r := request(client, "POST", entry.URL+"/mcp", "application/json", requests[op.method], "Authorization", "Bearer "+pair.Access,
				"Cookie", "synthetic=private", "Mcp-Protocol-Version", "2026-07-28", principalHeader, "untrusted",
				grantHeader, randomValue(), "Mcp-Auth-Extra", "untrusted")
			Expect(r.StatusCode).To(Equal(200))
			Expect(r.Header.Get("Mcp-Session-Id")).To(Equal("fixture-event-session"))
			Expect(r.Header.Get(principalHeader)).To(BeEmpty())
			Expect(bodyOf(r)).To(Equal(results[op.method]))
			if i == 0 {
				pair = pairFrom(post(peer, second.URL, "/auth/token", refreshFields(id, pair.Refresh)))
			}
		}

		revoked := post(client, entry.URL, "/auth/revoke", url.Values{"client_id": {id}, "token": {pair.Refresh}})
		Expect(revoked.StatusCode).To(Equal(200))
		Expect(request(peer, "POST", second.URL+"/mcp", "application/json", requests[operations[0].method],
			"Authorization", "Bearer "+pair.Access).StatusCode).To(Equal(401))

	})

	It("revokes access-only tokens and has no grant-status endpoint", func(ctx SpecContext) {
		db := integrationDB(ctx)
		cfg := fixtureConfig("")
		entry, browser := site(newServer(cfg, db))
		Expect(request(browser, "POST", entry.URL+"/_sidecar/grant-status", "application/json", `{}`).StatusCode).To(Equal(404))
		id := randomValue()
		Expect(db.putClient(ctx, client{id: id, name: "Access-only event client", method: "none", redirects: []string{fixtureRedirect}})).To(Succeed())
		verifier := randomValue()
		code := approve(browser, entry.URL, startLogin(browser, entry.URL, authorizeFields(id, verifier))).Query().Get("code")
		pair := pairFrom(post(browser, entry.URL, "/auth/token", exchangeFields(id, verifier, code)))
		Expect(pair.Refresh).To(BeEmpty())
		grant, err := db.accessGrant(ctx, pair.Access, cfg.issuer, cfg.resource)
		Expect(err).NotTo(HaveOccurred())
		Expect(grant.ID).NotTo(BeEmpty())
		Expect(post(browser, entry.URL, "/auth/revoke", url.Values{"client_id": {id}, "token": {pair.Access}}).StatusCode).To(Equal(200))
		Expect(request(browser, "GET", entry.URL+"/mcp", "", "", "Authorization", "Bearer "+pair.Access).StatusCode).To(Equal(401))
	})
})
