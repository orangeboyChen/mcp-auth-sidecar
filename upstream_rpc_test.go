package main

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strconv"
	"strings"
	"sync/atomic"
	"time"

	. "github.com/onsi/ginkgo/v2"
	. "github.com/onsi/gomega"
)

const (
	proxyFixtureKey   = "synthetic-upstream-key-not-the-oauth-token"
	proxyStaticToken  = "synthetic-static-bearer-key-for-gateway"
	proxyRotatedToken = "synthetic-replacement-static-key-for-gateway"
)

type fixtureRoundTrip func(*http.Request) (*http.Response, error)

func (f fixtureRoundTrip) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

func proxyLogin(h *http.Client, base string) (string, tokenPair) {
	id, _ := registerFixture(h, base, "none")
	verifier := randomValue()
	code := approve(h, base, startLogin(h, base, authorizeFields(id, verifier))).Query().Get("code")
	return id, pairFrom(post(h, base, "/auth/token", exchangeFields(id, verifier, code)))
}

func proxyRPC(h *http.Client, base, access, method string, params any, more ...string) *http.Response {
	payload, _ := json.Marshal(map[string]any{"jsonrpc": "2.0", "id": 1, "method": method, "params": params})
	headers := []string{"Authorization", "Bearer " + access, "Mcp-Protocol-Version", "2026-07-28"}
	return request(h, "POST", base+"/mcp", "application/json", string(payload), append(headers, more...)...)
}

var _ = Describe("API-key upstream mediation", func() {
	It("verifies and signs OAuth callbacks across refresh and revocation while preserving upstream bearer authentication", func(ctx SpecContext) {
		db := integrationDB(ctx)
		const destination = "https://receiver.example.test/callback"
		clientSecret := bytes.Repeat([]byte{31}, 32)
		eventSecretText := "whsec_" + base64.StdEncoding.EncodeToString(clientSecret)
		var sent, verified atomic.Int32
		var callbackURL, callbackKey atomic.Value
		var publicBase atomic.Value
		var eventClientStatus atomic.Int32
		eventClientStatus.Store(204)
		var upstreamDenied atomic.Bool
		receiver := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			defer GinkgoRecover()
			raw, err := io.ReadAll(r.Body)
			Expect(err).NotTo(HaveOccurred())
			Expect(r.Header.Get("Authorization")).To(BeEmpty())
			Expect(r.Header.Get("Webhook-Signature")).To(Equal(webhookSignature(clientSecret, r.Header.Get("Webhook-Id"), r.Header.Get("Webhook-Timestamp"), raw)))
			var msg struct{ Type, Challenge string }
			Expect(json.Unmarshal(raw, &msg)).To(Succeed())
			if msg.Type == "verification" {
				if eventClientStatus.Load() == 503 {
					w.WriteHeader(503)
					return
				}
				verified.Add(1)
				writeJSON(w, 200, map[string]string{"challenge": msg.Challenge})
				return
			}
			Expect(r.Header.Get("X-MCP-Subscription-Id")).To(HavePrefix("sub_"))
			sent.Add(1)
			w.WriteHeader(int(eventClientStatus.Load()))
		}))
		DeferCleanup(receiver.Close)

		send := func(rawURL string, secret []byte, id, stamp string, payload []byte, signed bool) int {
			u, err := url.Parse(rawURL)
			Expect(err).NotTo(HaveOccurred())
			req, err := http.NewRequest("POST", publicBase.Load().(string)+u.Path, bytes.NewReader(payload))
			Expect(err).NotTo(HaveOccurred())
			req.Header.Set("Webhook-Id", id)
			req.Header.Set("Webhook-Timestamp", stamp)
			req.Header.Set("X-MCP-Subscription-Id", "fixture-subscription")
			if signed {
				req.Header.Set("Webhook-Signature", webhookSignature(secret, id, stamp, payload))
			}
			resp, err := receiver.Client().Do(req)
			Expect(err).NotTo(HaveOccurred())
			defer resp.Body.Close()
			if resp.StatusCode == 200 {
				var challenge struct{ Challenge string }
				Expect(json.NewDecoder(resp.Body).Decode(&challenge)).To(Succeed())
				Expect(challenge.Challenge).To(Equal("upstream-challenge"))
			}
			return resp.StatusCode
		}
		upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			defer GinkgoRecover()
			Expect(r.Header.Get("Authorization")).To(Equal("Bearer " + proxyFixtureKey))
			Expect(r.Header.Get(principalHeader)).To(BeEmpty())
			Expect(r.Header.Get(grantHeader)).To(BeEmpty())
			var request struct {
				Method string
				Params struct{ Delivery struct{ URL, Secret string } }
			}
			Expect(json.NewDecoder(r.Body).Decode(&request)).To(Succeed())
			Expect(request.Params.Delivery.URL).NotTo(Equal(destination))
			switch request.Method {
			case "events/subscribe":
				secret, ok := eventSecret(request.Params.Delivery.Secret)
				Expect(ok).To(BeTrue())
				Expect(secret).NotTo(Equal(clientSecret))
				if upstreamDenied.Load() {
					writeJSON(w, 200, map[string]any{"jsonrpc": "2.0", "id": 1, "error": map[string]string{"message": "fixture denied"}})
					return
				}
				// The application only performs its normal webhook handshake.
				status := send(request.Params.Delivery.URL, secret, "fixture-verification", strconv.FormatInt(time.Now().Unix(), 10),
					[]byte(`{"type":"verification","challenge":"upstream-challenge"}`), true)
				Expect(status).To(Equal(200))
				callbackURL.Store(request.Params.Delivery.URL)
				callbackKey.Store(secret)
			case "events/unsubscribe":
				Expect(request.Params.Delivery.Secret).To(BeEmpty())
			default:
				Fail("unexpected upstream RPC method")
			}
			writeJSON(w, 200, map[string]any{"jsonrpc": "2.0", "id": 1, "result": map[string]string{"id": "fixture-subscription"}})
		}))
		DeferCleanup(upstream.Close)
		env := envFixture()
		env["UPSTREAM_URL"] = upstream.URL + "/mcp"
		env["UPSTREAM_API_KEY"] = proxyFixtureKey
		env["STATIC_BEARER_TOKEN"] = proxyStaticToken
		env["EVENTS_CALLBACK_HOST"] = "receiver.example.test"
		env["EVENTS_ENCRYPTION_KEY"] = base64.StdEncoding.EncodeToString(bytes.Repeat([]byte{9}, 32))
		cfg, err := loadConfig(lookup(env))
		Expect(err).NotTo(HaveOccurred())
		s := newServer(cfg, db)
		s.eventHTTP = &http.Client{Transport: fixtureRoundTrip(func(r *http.Request) (*http.Response, error) {
			actual, _ := url.Parse(receiver.URL)
			req := r.Clone(r.Context())
			req.URL.Host = actual.Host
			return receiver.Client().Transport.RoundTrip(req)
		})}
		public, h := site(s)
		publicBase.Store(public.URL)
		id, grant := proxyLogin(h, public.URL)
		event := map[string]any{"name": "fixture.created", "arguments": map[string]any{"kind": "synthetic"},
			"delivery": map[string]string{"mode": "webhook", "url": destination, "secret": eventSecretText}}
		unsubscribe := map[string]any{"name": event["name"], "arguments": event["arguments"],
			"delivery": map[string]string{"url": destination}}
		invalid := map[string]any{"name": event["name"], "delivery": map[string]string{"mode": "webhook", "url": "https://other.example.test/callback", "secret": eventSecretText}}
		Expect(bodyOf(proxyRPC(h, public.URL, grant.Access, "events/subscribe", invalid))).To(ContainSubstring("Invalid event or callback destination"))
		for _, invalid := range []struct {
			params map[string]any
			want   string
		}{
			{map[string]any{"name": event["name"], "delivery": event["delivery"], "arguments": "not an object"}, "Invalid event arguments"},
			{map[string]any{"name": event["name"], "delivery": map[string]string{"mode": "sse", "url": destination}}, "Invalid webhook delivery settings"},
			{map[string]any{"name": event["name"], "delivery": map[string]string{"mode": "webhook", "url": destination, "secret": "invalid"}}, "Invalid webhook signing secret"},
			{map[string]any{"name": event["name"], "delivery": event["delivery"], "ttlMs": -1}, "Invalid event lifetime"},
		} {
			Expect(bodyOf(proxyRPC(h, public.URL, grant.Access, "events/subscribe", invalid.params))).To(ContainSubstring(invalid.want))
		}
		eventClientStatus.Store(503)
		Expect(bodyOf(proxyRPC(h, public.URL, grant.Access, "events/subscribe", event))).To(ContainSubstring("Callback verification failed"))
		eventClientStatus.Store(204)
		var subscribed struct{ Result struct{ ID string } }
		Expect(json.Unmarshal([]byte(bodyOf(proxyRPC(h, public.URL, grant.Access, "events/subscribe", event, principalHeader, "spoofed"))), &subscribed)).To(Succeed())
		Expect(subscribed.Result.ID).To(HavePrefix("sub_"))
		Expect(verified.Load()).To(Equal(int32(1)))

		urlFor := callbackURL.Load().(string)
		Expect(subscribed.Result.ID).To(Equal("sub_" + urlFor[strings.LastIndex(urlFor, "/")+1:]))
		key := callbackKey.Load().([]byte)
		payload := []byte(`{"eventId":"fixture","name":"fixture.created"}`)
		now := func() string { return strconv.FormatInt(time.Now().Unix(), 10) }
		Expect(send(urlFor, key, "unsigned", now(), payload, false)).To(Equal(401))
		Expect(send(urlFor, key, "invalid-challenge", now(), []byte(`{"type":"verification"}`), true)).To(Equal(400))
		Expect(send(urlFor, key, "expired-signature", "0", payload, true)).To(Equal(400))
		Expect(send(urlFor, key, "initial", now(), payload, true)).To(Equal(204))
		Expect(send(urlFor, key, "initial", now(), payload, true)).To(Equal(204))
		Expect(sent.Load()).To(Equal(int32(1)))

		_, unrelated := proxyLogin(h, public.URL)
		Expect(bodyOf(proxyRPC(h, public.URL, unrelated.Access, "events/unsubscribe", unsubscribe))).To(ContainSubstring("fixture-subscription"))
		grant = pairFrom(post(h, public.URL, "/auth/token", refreshFields(id, grant.Refresh)))
		Expect(send(urlFor, key, "after-refresh", now(), payload, true)).To(Equal(204))
		eventClientStatus.Store(503)
		Expect(send(urlFor, key, "retry", now(), payload, true)).To(Equal(503))
		eventClientStatus.Store(204)
		Expect(send(urlFor, key, "retry", now(), payload, true)).To(Equal(204))
		Expect(sent.Load()).To(Equal(int32(4)))

		Expect(post(h, public.URL, "/auth/revoke", url.Values{"client_id": {id}, "token": {grant.Refresh}}).StatusCode).To(Equal(200))
		Expect(send(urlFor, key, "after-revocation", now(), payload, true)).To(Equal(410))
		Expect(sent.Load()).To(Equal(int32(4)))

		upstreamDenied.Store(true)
		Expect(bodyOf(proxyRPC(h, public.URL, unrelated.Access, "events/subscribe", event))).To(ContainSubstring("fixture denied"))
		upstreamDenied.Store(false)
		Expect(bodyOf(proxyRPC(h, public.URL, unrelated.Access, "events/subscribe", event))).To(ContainSubstring("sub_"))
		Expect(bodyOf(proxyRPC(h, public.URL, unrelated.Access, "events/unsubscribe", unsubscribe))).To(ContainSubstring("fixture-subscription"))
		Expect(send(callbackURL.Load().(string), callbackKey.Load().([]byte), "after-unsubscribe", now(), payload, true)).To(Equal(410))

		Expect(bodyOf(proxyRPC(h, public.URL, unrelated.Access, "events/subscribe", event))).To(ContainSubstring("sub_"))
		eventClientStatus.Store(410)
		Expect(send(callbackURL.Load().(string), callbackKey.Load().([]byte), "removed-at-receiver", now(), payload, true)).To(Equal(410))
		eventClientStatus.Store(204)
		Expect(send(callbackURL.Load().(string), callbackKey.Load().([]byte), "removed-at-receiver", now(), payload, true)).To(Equal(410))

		Expect(bodyOf(proxyRPC(h, public.URL, proxyStaticToken, "events/subscribe", event))).To(ContainSubstring("sub_"))
		staticURL, staticKey := callbackURL.Load().(string), callbackKey.Load().([]byte)
		Expect(staticURL).NotTo(Equal(urlFor))
		Expect(bodyOf(proxyRPC(h, public.URL, unrelated.Access, "events/unsubscribe", unsubscribe))).To(ContainSubstring("fixture-subscription"))
		Expect(send(staticURL, staticKey, "static-event", now(), payload, true)).To(Equal(204))
		Expect(bodyOf(proxyRPC(h, public.URL, proxyStaticToken, "events/unsubscribe", unsubscribe))).To(ContainSubstring("fixture-subscription"))
		Expect(send(staticURL, staticKey, "static-unsubscribed", now(), payload, true)).To(Equal(410))

		Expect(bodyOf(proxyRPC(h, public.URL, proxyStaticToken, "events/subscribe", event))).To(ContainSubstring("sub_"))
		env["STATIC_BEARER_TOKEN"] = proxyRotatedToken
		rotated, err := loadConfig(lookup(env))
		Expect(err).NotTo(HaveOccurred())
		replica, _ := site(newServer(rotated, db))
		publicBase.Store(replica.URL)
		Expect(send(staticURL, staticKey, "static-token-rotated", now(), payload, true)).To(Equal(410))
	})

	It("binds configured preview outputs to the OAuth grant before forwarding a confirmation", func(ctx SpecContext) {
		db := integrationDB(ctx)
		var applied atomic.Int32
		upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			defer GinkgoRecover()
			Expect(r.Header.Get("Authorization")).To(Equal("Bearer " + proxyFixtureKey))
			var call struct {
				Params struct {
					Name      string
					Arguments map[string]any
				}
			}
			Expect(json.NewDecoder(r.Body).Decode(&call)).To(Succeed())
			var result any = map[string]any{"structuredContent": map[string]string{"fixture": "ok"}}
			switch call.Params.Name {
			case "preview_structured":
				result = map[string]any{"structuredContent": map[string]string{"confirmation_id": "fixture-preview-id"}}
			case "preview_invalid":
				w.WriteHeader(http.StatusBadGateway)
				return
			case "preview_text":
				result = map[string]any{"content": []map[string]string{{"type": "text", "text": `{"confirmation_id":"fixture-text-id"}`}}}
			case "confirm":
				value := call.Params.Arguments["confirmation_id"]
				if value == nil {
					value = call.Params.Arguments["CONFIRMATION_ID"]
				}
				Expect(value).To(BeElementOf("fixture-preview-id", "fixture-text-id"))
				applied.Add(1)
			}
			writeJSON(w, 200, map[string]any{"jsonrpc": "2.0", "id": 1, "result": result})
		}))
		DeferCleanup(upstream.Close)
		env := envFixture()
		env["UPSTREAM_URL"] = upstream.URL + "/mcp"
		env["UPSTREAM_API_KEY"] = proxyFixtureKey
		env["STATIC_BEARER_TOKEN"] = proxyStaticToken
		env["UPSTREAM_APPROVAL_ID_FIELDS"] = "confirmation_id"
		env["UPSTREAM_APPROVAL_PREVIEW_TOOLS"] = "preview_*"
		cfg, err := loadConfig(lookup(env))
		Expect(err).NotTo(HaveOccurred())
		s := newServer(cfg, db)
		public, h := site(s)
		id, first := proxyLogin(h, public.URL)
		_, other := proxyLogin(h, public.URL)
		input := func(tool string, args any) map[string]any { return map[string]any{"name": tool, "arguments": args} }
		parsePreview := func(access, tool string, raw bool) string {
			payload := bodyOf(proxyRPC(h, public.URL, access, "tools/call", input(tool, nil)))
			Expect(payload).NotTo(ContainSubstring("fixture-preview-id"))
			Expect(payload).NotTo(ContainSubstring("fixture-text-id"))
			var output struct {
				Result struct {
					StructuredContent map[string]string
					Content           []struct{ Text string }
				}
			}
			Expect(json.Unmarshal([]byte(payload), &output)).To(Succeed())
			if raw {
				Expect(output.Result.Content).To(HaveLen(1))
				Expect(json.Unmarshal([]byte(output.Result.Content[0].Text), &output.Result.StructuredContent)).To(Succeed())
			}
			alias := output.Result.StructuredContent["confirmation_id"]
			Expect(alias).To(MatchRegexp(opaqueValue.String()))
			return alias
		}
		previewID := parsePreview(first.Access, "preview_structured", false)
		textID := parsePreview(first.Access, "preview_text", true)
		Expect(bodyOf(proxyRPC(h, public.URL, first.Access, "tools/call", input("preview_invalid", nil)))).To(ContainSubstring("Unexpected upstream response"))
		Expect(bodyOf(proxyRPC(h, public.URL, first.Access, "tools/call", input("confirm", "not an object")))).To(ContainSubstring("Invalid tool arguments"))
		Expect(request(h, "POST", public.URL+"/mcp", "application/json", "invalid-json", "Authorization", "Bearer "+first.Access).StatusCode).To(Equal(400))
		for _, malformed := range []string{
			`{"jsonrpc":"2.0","id":1,"method":"tools/list","method":"tools/call"}`,
			`{"jsonrpc":"2.0","id":1,"method":"tools/list","Method":"tools/call"}`,
		} {
			Expect(request(h, "POST", public.URL+"/mcp", "application/json", malformed, "Authorization", "Bearer "+first.Access).StatusCode).To(Equal(400))
		}
		confirm := input("confirm", map[string]any{"CONFIRMATION_ID": previewID, "confirmed": true})
		Expect(bodyOf(proxyRPC(h, public.URL, first.Access, "tools/call", confirm, "Mcp-Name", "different"))).To(ContainSubstring("MCP tool name mismatch"))
		Expect(bodyOf(proxyRPC(h, public.URL, other.Access, "tools/call", confirm))).To(ContainSubstring("Approval is unavailable"))
		Expect(bodyOf(proxyRPC(h, public.URL, first.Access, "tools/call", input("confirm",
			map[string]string{"confirmation_id": "fixture-preview-id", "CONFIRMATION_ID": "duplicate"})))).To(ContainSubstring("Invalid approval ID"))
		Expect(applied.Load()).To(BeZero())
		first = pairFrom(post(h, public.URL, "/auth/token", refreshFields(id, first.Refresh)))
		Expect(bodyOf(proxyRPC(h, public.URL, first.Access, "tools/call", confirm))).To(ContainSubstring("ok"))
		Expect(bodyOf(proxyRPC(h, public.URL, first.Access, "tools/call", input("confirm",
			map[string]string{"confirmation_id": textID})))).To(ContainSubstring("ok"))
		Expect(applied.Load()).To(Equal(int32(2)))

		staticID := parsePreview(proxyStaticToken, "preview_structured", false)
		confirmStatic := input("confirm", map[string]any{"confirmation_id": staticID, "confirmed": true})
		Expect(bodyOf(proxyRPC(h, public.URL, first.Access, "tools/call", confirmStatic))).To(ContainSubstring("Approval is unavailable"))
		Expect(bodyOf(proxyRPC(h, public.URL, proxyStaticToken, "tools/call", confirm))).To(ContainSubstring("Approval is unavailable"))
		Expect(bodyOf(proxyRPC(h, public.URL, proxyStaticToken, "tools/call", confirmStatic))).To(ContainSubstring("ok"))
		Expect(applied.Load()).To(Equal(int32(3)))

		env["STATIC_BEARER_TOKEN"] = proxyRotatedToken
		rotated, err := loadConfig(lookup(env))
		Expect(err).NotTo(HaveOccurred())
		replica, replicaClient := site(newServer(rotated, db))
		Expect(proxyRPC(replicaClient, replica.URL, proxyStaticToken, "tools/call", confirmStatic).StatusCode).To(Equal(401))
		Expect(bodyOf(proxyRPC(replicaClient, replica.URL, proxyRotatedToken, "tools/call", confirmStatic))).To(ContainSubstring("Approval is unavailable"))
		Expect(applied.Load()).To(Equal(int32(3)))
		Expect(bodyOf(proxyRPC(h, public.URL, first.Access, "events/subscribe", map[string]any{}))).To(ContainSubstring("Event forwarding is unavailable"))
		Expect(proxyRPC(h, public.URL, first.Access, "tools/list", map[string]string{},
			"Mcp-Method", "tools/call").StatusCode).To(Equal(400))
	})

	It("rejects incomplete mediation configuration", func() {
		for _, config := range []map[string]string{
			{"EVENTS_CALLBACK_HOST": "not-a-host"},
			{"EVENTS_ENCRYPTION_KEY": base64.StdEncoding.EncodeToString(bytes.Repeat([]byte{1}, 32)), "EVENTS_CALLBACK_HOST": "receiver.example"},
			{"UPSTREAM_API_KEY": proxyFixtureKey, "UPSTREAM_APPROVAL_ID_FIELDS": "confirmation-id", "UPSTREAM_APPROVAL_PREVIEW_TOOLS": "preview"},
			{"UPSTREAM_API_KEY": proxyFixtureKey, "UPSTREAM_APPROVAL_ID_FIELDS": "confirmation_id"},
			{"UPSTREAM_API_KEY": proxyFixtureKey, "UPSTREAM_APPROVAL_PREVIEW_TOOLS": "*"},
			{"EVENTS_TRUSTED_CIDRS": "0.0.0.0/0"},
		} {
			env := envFixture()
			for k, v := range config {
				env[k] = v
			}
			_, err := loadConfig(lookup(env))
			Expect(err).To(HaveOccurred(), fmt.Sprintf("accepted incomplete configuration %v", config))
		}
	})
})
