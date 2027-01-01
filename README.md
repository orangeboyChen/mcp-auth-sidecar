# MCP Auth Sidecar

MCP Auth Sidecar adds OAuth 2.1 authorization to an HTTP MCP server. It runs as one Go binary and one small container. Deploy it alongside an upstream in a Kubernetes Pod or run it as a standalone reverse proxy. PostgreSQL stores OAuth state and enables authorization to work across replicas.

```mermaid
flowchart LR
    C[MCP client] -->|HTTPS| T[TLS ingress]
    T -->|private HTTP on 8080| A[MCP Auth Sidecar]
    A -->|Streamable HTTP| M[MCP server on Pod loopback]
    A --> P[(PostgreSQL)]
    A -.->|optional HTTPS login| O[OIDC provider]
```

The sidecar authenticates each MCP POST, GET, and DELETE. It preserves JSON-RPC payloads, MCP session and protocol headers, and SSE event IDs. SSE streams as the upstream sends it. Canceling a client request cancels the upstream request. Body size limits apply to incoming requests, and SSE responses can remain open.

## Configure

Use environment variables for the binary and container. The sidecar listens on port 8080. Supply a dedicated PostgreSQL database or schema with privileges to create and migrate the sidecar's tables and indexes. The sidecar uses GORM for all database access. At startup, replicas serialize schema changes with a PostgreSQL row lock. Sidecar replicas should use the same database, public URLs, credentials, and refresh policy.

| Variable | Default | Purpose |
| --- | --- | --- |
| `DATABASE_URL` | Required | PostgreSQL URL, including explicit `sslmode`. Use `verify-full` with a trusted database CA in production. `disable` is available for isolated development. |
| `ISSUER_URL` | Required | Canonical public HTTPS issuer, for example `https://mcp.example.com` or `https://mcp.example.com/auth`. Omit the trailing slash. |
| `RESOURCE_URL` | Required | Canonical public HTTPS MCP endpoint, for example `https://mcp.example.com/mcp`. Match the client connection URL, including any trailing slash in the resource path. |
| `UPSTREAM_URL` | `http://127.0.0.1:3000/mcp` | Private MCP endpoint. For a standalone service, use an administrator-controlled private HTTP or HTTPS address. |
| `ENABLE_DCR` | `false` | Turn on RFC 7591 dynamic client registration for clients that need it. |
| `MAX_REQUEST_BYTES` | `8388608` | Maximum inbound MCP request body, up to 64 MiB. |
| `UPSTREAM_API_KEY` | Disabled | Configured upstream bearer key sent only after gateway authentication. Requires loopback HTTP or HTTPS. |
| `REFRESH_TOKEN_TTL` | `720h` | Grant lifetime in fixed mode or idle window in sliding mode. Use a Go duration of at least one second. |
| `REFRESH_TOKEN_SLIDING` | `false` | Allow a successful refresh rotation to extend the grant idle window. |
| `REFRESH_TOKEN_MAX_LIFETIME` | `4320h` | Absolute lifetime for grants issued in sliding mode. It must be at least as long as the idle window. |
| `CIMD_TRUSTED_CLIENTS` | Empty | JSON array of exact HTTPS metadata URLs and allowed destination CIDRs; use for self-hosted CIMD clients with private DNS. |
| `CIMD_TRUSTED_CIDRS` | Empty | Comma-separated CIDRs for trusted private or synthetic CIMD destination addresses, such as a controlled Fake-IP range. |
| `OIDC_ISSUER_URL` | Required | External OIDC provider's exact HTTPS issuer used for user sign-in. |
| `OIDC_CLIENT_ID` | Required | Client ID issued by the OIDC provider to the sidecar. |
| `OIDC_CLIENT_SECRET` | Required | Confidential client secret issued by that provider. |
| `OIDC_ALLOWED_SUBJECTS` | Optional | Comma-separated exact `sub` values from the configured issuer. |
| `OIDC_ALLOWED_EMAILS` | Optional | Comma-separated exact email addresses; requests the email scope and requires a signed ID token with `email_verified: true`. Configure at least one subject or verified email. |

### Kubernetes

Adapt [the Kubernetes example](examples/kubernetes.yaml) to your cluster. It includes an upstream bound to Pod loopback, the auth container, a Secret for the database and OIDC client credentials, a ClusterIP Service and ingress policy for port 8080, and a TLS Ingress. Supply the Ingress class and certificate Secret used by your controller. Configure HTTPS redirection and disable SSE response buffering at that controller. For a private PostgreSQL CA, mount the CA read-only and point `sslrootcert` in the database URL to that file. Keep the upstream port off Services, Ingress rules, and host ports.

Run one replica for a stateful upstream until its session routing is defined. Replicating the sidecar shares OAuth state only. An upstream that keeps `Mcp-Session-Id` state in process needs its own shared state or a routing policy that keeps a session on the same upstream.

## Connect a client

For an OAuth-capable MCP client, enter the public `RESOURCE_URL` as its Streamable HTTP server URL. An unauthenticated request yields a Bearer challenge pointing to RFC 9728 Protected Resource Metadata. The metadata points to the issuer, and the client can discover RFC 8414 authorization server metadata at `/.well-known/oauth-authorization-server` with the issuer path appended.

1. The client uses its HTTPS Client ID Metadata Document (CIMD) URL as its client ID when supported. The document must contain that exact `client_id`, a `client_name`, and registered `redirect_uris`. Use `token_endpoint_auth_method: "none"` for CIMD, or explicitly list `"none"` in `token_endpoint_auth_methods_supported` when the client prefers another method. The sidecar negotiates only public-client authorization code with PKCE and optional refresh; additional CIMD capabilities are ignored, not enabled. Confidential-only clients and token requests containing client assertions remain unsupported. DCR registration retains its strict validation.
2. When `ENABLE_DCR=true`, clients that use dynamic registration can post metadata to the advertised `registration_endpoint`. DCR supports public clients and confidential clients using `client_secret_basic` or `client_secret_post`. Save the returned client information under the discovered issuer. DCR is a compatibility option deprecated in the MCP 2026-07-28 specification.
3. The client requests an authorization code with PKCE S256 and `resource` equal to `RESOURCE_URL`. The consent screen shows the client, registered redirect, and `mcp:access` permission. Sign in using the configured OIDC provider. The redirect contains the issuer and the original state when supplied.
4. The client exchanges the code with the verifier and the same `resource`. A supplied token-request `redirect_uri` must exactly match the authorization request. It then sends `Authorization: Bearer <access_token>` on each MCP request. Refresh requests also include `resource`.

All OAuth clients share the single `mcp:access` scope. It grants access to the operations exposed by the MCP server. A client can use the RFC 7009 revocation endpoint to revoke an access token or its refresh token family.

### Refresh lifetime

In fixed mode, a refresh grant expires `REFRESH_TOKEN_TTL` after issuance. With sliding enabled, each successful refresh rotation can move the idle deadline forward by up to `REFRESH_TOKEN_TTL`, capped by the absolute deadline stored when the grant was issued. Existing fixed grants keep their original deadlines. A refresh request that presents an expired, revoked, or previously rotated token cannot extend a grant. The absolute deadline still requires a new authorization after it passes.

### OIDC login

Register a confidential OIDC client with callback `<ISSUER_URL>/oidc/callback`, including any issuer path. The provider must advertise PKCE S256 and HTTPS authorization, token, and JWKS endpoints. Configure the OAuth provider issuer, client ID, client secret and an explicit subject or verified-email allowlist. The sidecar verifies the ID token signature, issuer, expiry, nonce, and subject. It requires the OIDC client ID as the sole audience and validates the authorized party claim when present.

## Upstream authentication

For a key-authenticated upstream, configure `UPSTREAM_API_KEY` with the
application's own API key. After validating the client's OAuth access token,
the sidecar sends `Authorization: Bearer <key>` to the upstream.
The application's API key determines upstream permissions. The sidecar strips
client credentials and identity headers and forwards MCP requests and
responses without interpreting their payloads. The application owns its
confirmation and event subscription lifecycle. Revoking OAuth blocks future
requests through the sidecar. Existing upstream subscriptions continue under
the application's rules.

## Security model

- Terminate HTTPS at a trusted proxy and keep port 8080 private. Public endpoint URLs come from configuration, and browser session cookies are always Secure, HttpOnly, SameSite=Lax, and host-only. Forwarded headers have no influence on issuer, client identity, or rate limiting.
- MCP requests accept no browser Origin header or one matching the public resource origin. Login forms check the issuer origin when present and bind each consent request to the browser cookie. Numeric loopback redirect addresses may vary their port per RFC 8252. HTTPS and localhost hostnames use exact matching.
- CIMD fetches require HTTPS and a valid certificate. The sidecar validates every DNS answer, connects to an approved numeric address with TLS verification for the original host, and refuses redirects. Loopback, link-local, special-use ranges, and cloud metadata addresses are blocked. Explicitly trusted CIDRs permit configured private, carrier-grade NAT, or benchmark ranges. To scope additional trust to a single CIMD client, set `CIMD_TRUSTED_CLIENTS` to a JSON array, for example:
  ```json
  [{"url":"https://client.example.test:8443/oauth/client.json","cidrs":["10.0.0.5/32"]}]
  ```
  This exact URL (including port, path and query, if present) is the client ID; it gains only those additional CIDRs. An alternate URL on the same host does not gain trust. Use the narrowest CIDRs possible; ordinary HTTPS certificate verification, address checks, blocked special destinations and redirect refusal remain in force. Global `CIMD_TRUSTED_CIDRS` applies as before. OAuth redirect URIs are still validated against the client metadata; this setting does not constrain their domains or ports. The administrator-configured upstream has a separate transport and policy.
- Client secrets, OAuth codes, browser keys, and tokens are stored as digests. Authorization codes live for two minutes, consent sessions for ten minutes, and access tokens for up to fifteen minutes. Refresh tokens rotate at each use. A valid authorization-code or refresh-token replay revokes the related token family. PostgreSQL expires and cleans up old state.
- Outbound MCP requests carry protocol and representation headers. The sidecar strips the client Authorization header, cookies, proxy identity headers, and request trailers. Upstream cookies, upgrades, and HTTP redirects are blocked. Protect the upstream from direct access at deployment.
- OIDC sign-in and OAuth enrollment use shared database rate limits. The connection peer is the per-peer key, so clients behind one ingress can share a bucket. Authorization and readiness fail closed when PostgreSQL is unavailable. Already-open streams retain the authorization granted at their start. Configure ingress logs to omit credential headers and authorization query parameters.

## Troubleshooting

| Symptom | Check |
| --- | --- |
| `401 Unauthorized` or a discovery loop | Read the challenge's `resource_metadata` URL and confirm that both metadata endpoints are reachable over HTTPS. Use the current access token and the same resource where it was issued. |
| `invalid_target` | Send the advertised public resource in the authorization, code exchange, and refresh requests. Check host, path, port, and trailing slash. |
| `invalid_client` or missing registration | Check the sidecar log's `reason` for CIMD DNS, address policy, TLS, timeout, response, and metadata failures. Registration using DCR requires `ENABLE_DCR=true`. |
| Redirect rejected | Match the registered redirect URI, including its path and query. Use HTTPS or an HTTP loopback callback. |
| `invalid_grant` | Check the PKCE verifier, expiration, and client binding. Start a fresh authorization after replay or revocation. Refresh clients should serialize rotation. |
| OIDC sign-in returns `429` | Wait for `Retry-After`. Traffic arriving via one ingress may share a rate limit. |
| OIDC login returns `503` | Check discovery, HTTPS and certificate trust, and S256 support. |
| `/readyz` returns `503` | Check database reachability, TLS settings, user permissions, and database availability. `/healthz` only checks that the process serves HTTP. |
| MCP requests return `502` or SSE stalls | Check the sidecar log's upstream failure category, the private listener, and ingress response buffering. The upstream has 30 seconds to send response headers. Diagnostic logs omit URLs, credentials, and payloads. |

## Develop

Use Go 1.27.5 or later and set `TEST_DATABASE_URL` to a disposable PostgreSQL database. The integration suite clears and recreates sidecar tables in that database.

```bash
gofmt -l .
go mod tidy -diff
go mod verify
go generate ./...
go vet ./...
go test -race -covermode=atomic -coverpkg=./... -coverprofile=coverage.out ./...
./scripts/check-coverage.sh coverage.out
go build ./...
docker build -t mcp-auth-sidecar:smoke .
./scripts/smoke-image.sh mcp-auth-sidecar:smoke
```

CI runs source and PostgreSQL checks and runs Docker smoke tests on native Linux amd64 and arm64 GitHub runners. The manual Release workflow accepts a version or a patch, minor, or major bump. Use a SemVer core version with an optional prerelease suffix so the version maps directly to a GHCR tag. Release runs the full tests, pushes the platform images by digest, smoke tests each digest, verifies the multi-platform index, then publishes the version tag and GitHub Release.

## Specifications

- [MCP Authorization 2026-07-28](https://modelcontextprotocol.io/specification/2026-07-28/basic/authorization)
- [OAuth 2.1](https://datatracker.ietf.org/doc/draft-ietf-oauth-v2-1/) and [OAuth security best current practice](https://www.rfc-editor.org/rfc/rfc9700)
- [Protected Resource Metadata (RFC 9728)](https://www.rfc-editor.org/rfc/rfc9728), [Authorization Server Metadata (RFC 8414)](https://www.rfc-editor.org/rfc/rfc8414), and [Authorization Server Issuer Identification (RFC 9207)](https://www.rfc-editor.org/rfc/rfc9207)
- [Client ID Metadata Documents](https://datatracker.ietf.org/doc/draft-ietf-oauth-client-id-metadata-document/) and [Dynamic Client Registration (RFC 7591)](https://www.rfc-editor.org/rfc/rfc7591)
- [PKCE (RFC 7636)](https://www.rfc-editor.org/rfc/rfc7636), [Resource Indicators (RFC 8707)](https://www.rfc-editor.org/rfc/rfc8707), and [Token Revocation (RFC 7009)](https://www.rfc-editor.org/rfc/rfc7009)

When configuring OIDC, at least one exact subject or verified email is required. Email matching is opt-in, case-sensitive, and requires an affirmative signed `email_verified` claim. Grant identity remains the verified issuer and subject.


## Shared authentication database

To share storage across services, point each sidecar at the same dedicated
PostgreSQL database. Keep the exact same `ISSUER_URL` and `RESOURCE_URL` values on all
replicas of a service. Assign a different pair to every distinct protected
resource. All replicas share one set of tables and serialize schema creation.
Browser sessions, authorization codes and grants retain the issuer and resource
binding. Access and refresh tokens inherit that binding from their family.
Registered clients, CIMD cache entries and rate-limit buckets use keys scoped to
the pair. Expiry cleanup runs within the same scope.

All binaries using the shared database must support this isolation. PostgreSQL
credentials are trusted for the entire authentication database. On an existing
database, clients with older, unscoped dynamic registrations must register
and authorize again.
Provision a dedicated role with access to this database and keep its credentials
away from the business containers. For cutover, rollback and retirement, see
[the deployment guide](docs/shared-database-cutover.md).
