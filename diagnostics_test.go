package main

import (
	"bytes"
	"context"
	"crypto/tls"
	"errors"
	"log"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"

	. "github.com/onsi/ginkgo/v2"
	. "github.com/onsi/gomega"
	"go.uber.org/mock/gomock"
)

var _ = Describe("redacted outbound diagnostics", func() {
	It("keeps CIMD failures generic for clients and logs DNS, policy, timeout and TLS categories", func(ctx SpecContext) {
		db := integrationDB(ctx)
		cfg := fixtureConfig("")
		resolver := NewMockipResolver(gomock.NewController(GinkgoT()))
		resolver.EXPECT().LookupNetIP(gomock.Any(), "ip", "lookup.example.").Return(nil, &net.DNSError{
			Err: "synthetic-private-detail", Name: "lookup.example", Server: "synthetic-resolver-address",
		})
		resolver.EXPECT().LookupNetIP(gomock.Any(), "ip", "slow.example.").Return(nil, context.DeadlineExceeded)
		s := newServer(cfg, db)
		s.metadata = newMetadataClient(nil, resolver)
		var logs bytes.Buffer
		s.logger = log.New(&logs, "", 0)
		ts, h := site(s)
		check := func(id, reason string) {
			q := authorizeFields(id, randomValue())
			response := request(h, "GET", ts.URL+"/auth/authorize?"+q.Encode(), "", "")
			Expect(response.StatusCode).To(Equal(http.StatusBadRequest))
			Expect(bodyOf(response)).To(MatchJSON(`{"error":"invalid_client"}`))
			Expect(logs.String()).To(ContainSubstring("CIMD discovery failed reason=" + reason + "\n"))
		}
		check("https://lookup.example/private-metadata?token=synthetic-secret", "dns_lookup")
		check("https://slow.example/private-metadata", "timeout")
		check("https://127.0.0.1/private-metadata", "address_blocked")

		fixture := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			http.Error(w, "unexpected", http.StatusInternalServerError)
		}))
		DeferCleanup(fixture.Close)
		s.metadata.http.Transport = &http.Transport{TLSClientConfig: &tls.Config{MinVersion: tls.VersionTLS12}}
		check(fixture.URL+"/private-metadata?token=synthetic-secret", "tls_certificate")
		for _, fragment := range []string{"synthetic-private-detail", "synthetic-resolver-address", "private-metadata", "synthetic-secret", "lookup.example"} {
			Expect(logs.String()).NotTo(ContainSubstring(fragment))
		}
	})

	It("reports upstream transport and stream failures without writing supplied error text", func(ctx SpecContext) {
		db := integrationDB(ctx)
		cfg := fixtureConfig("http://synthetic-upstream.example.test/private-resource")
		s := newServer(cfg, db)
		var logs bytes.Buffer
		logger := log.New(&logs, "", 0)
		s.proxy = newProxy(cfg, logger)
		s.proxy.Transport = roundTripFunc(func(_ *http.Request) (*http.Response, error) {
			return nil, &url.Error{Op: "Get", URL: "https://synthetic-upstream.example.test/private-resource?token=secret-value",
				Err: context.DeadlineExceeded}
		})
		ts, h := site(s)
		id, _ := registerFixture(h, ts.URL, "none")
		verifier := randomValue()
		code := approve(h, ts.URL, startLogin(h, ts.URL, authorizeFields(id, verifier))).Query().Get("code")
		pair := pairFrom(post(h, ts.URL, "/auth/token", exchangeFields(id, verifier, code)))
		response := request(h, "GET", ts.URL+"/mcp", "", "", "Authorization", "Bearer "+pair.Access)
		Expect(response.StatusCode).To(Equal(502))
		Expect(bodyOf(response)).To(ContainSubstring("MCP upstream unavailable"))
		Expect(logs.String()).To(ContainSubstring("MCP upstream request failed reason=timeout"))
		s.proxy.ErrorLog.Print(errors.New("synthetic-private-stream-failure"))
		Expect(logs.String()).To(ContainSubstring("reason=stream_io"))
		for _, fragment := range []string{"private-resource", "secret-value", "synthetic-private-stream-failure", pair.Access} {
			Expect(logs.String()).NotTo(ContainSubstring(fragment))
		}
	})
})
