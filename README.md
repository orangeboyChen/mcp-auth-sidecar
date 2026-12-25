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

Use environment variables for the binary and container. Supply a dedicated PostgreSQL database or schema with privileges to create and migrate the sidecar's tables and indexes. The sidecar uses GORM for all database access. At startup, replicas serialize schema changes with a PostgreSQL row lock. Sidecar replicas should use the same database, public URLs, credentials, and refresh policy.

| Variable | Default | Purpose |
| --- | --- | --- |
| `DATABASE_URL` | Required | PostgreSQL URL, including explicit `sslmode`. Use `verify-full` with a trusted database CA in production. `disable` is available for isolated development. |
| `ISSUER_URL` | Required | Canonical public HTTPS issuer, for example `https://mcp.example.com` or `https://mcp.example.com/auth`. Omit the trailing slash. |
| `RESOURCE_URL` | Required | Canonical public HTTPS MCP endpoint, for example `https://mcp.example.com/mcp`. Match the client connection URL, including any trailing slash in the resource path. |
| `DATABASE_SHARED` | `false` | Enable on every sidecar using the dedicated shared authentication database. State is bound to the exact issuer and resource pair. |
| `UPSTREAM_URL` | `http://127.0.0.1:3000/mcp` | Private MCP endpoint. For a standalone service, use an administrator-controlled private HTTP or HTTPS address. |
| `LISTEN_ADDR` | `:8080` | Private HTTP bind address. |
| `ADMIN_USERNAME` | `admin` | Local administrator username. |
| `ADMIN_PASSWORD_HASH` | Disabled | Optional legacy local login; a bcrypt hash with cost 12 through 16. Omit for external-provider-only login. |
| `ENABLE_DCR` | `true` | Advertise and accept RFC 7591 dynamic client registration. Turn this off after registration if all clients already have a client ID. |
| `MAX_REQUEST_BYTES` | `8388608` | Maximum inbound MCP request body, up to 64 MiB. |
| `STATIC_BEARER_TOKEN` | Disabled | Independent static credential for trusted clients that can set an Authorization header. Supply a randomly generated, URL-safe value of at least 32 characters. |
| `UPSTREAM_API_KEY` | Disabled | Configured upstream bearer key sent only after gateway authentication. Requires loopback HTTP or HTTPS. |
| `EVENTS_ENCRYPTION_KEY` | Disabled | Base64-encoded 32-byte key shared by gateway replicas. Enables encrypted storage of callback signing secrets when paired with an allowed callback host. |
| `EVENTS_CALLBACK_HOST` | Disabled | Exact HTTPS hostname allowed for client webhook destinations. |
| `EVENTS_TRUSTED_CIDRS` | Disabled | Optional CIDRs for explicitly trusted webhook destination address exceptions. |
| `UPSTREAM_APPROVAL_ID_FIELDS` | Disabled | Comma-separated, top-level tool argument and result field names that carry confirmation IDs. |
| `UPSTREAM_APPROVAL_PREVIEW_TOOLS` | Disabled | Comma-separated preview tool name patterns. An optional trailing `*` matches a name prefix. |
| `UPSTREAM_GRANT_STATUS_TOKEN` | Disabled | Enables trusted upstream identity headers and authenticates the grant status endpoint. Use an independent, randomly generated Bearer credential of at least 32 characters. |
| `REFRESH_TOKEN_TTL` | `720h` | Grant lifetime in fixed mode or idle window in sliding mode. Use a Go duration of at least one second. |
| `REFRESH_TOKEN_SLIDING` | `false` | Allow a successful refresh rotation to extend the grant idle window. |
| `REFRESH_TOKEN_MAX_LIFETIME` | `4320h` | Absolute lifetime for grants issued in sliding mode. It must be at least as long as the idle window. |
| `CIMD_TRUSTED_CIDRS` | Empty | Comma-separated CIDRs for trusted private or synthetic CIMD destination addresses, such as a controlled Fake-IP range. |
| `OIDC_ISSUER_URL` | Disabled | Optional OIDC provider's exact HTTPS issuer. |
| `OIDC_CLIENT_ID` | Required with OIDC | Client ID issued by the OIDC provider to the sidecar. |
| `OIDC_CLIENT_SECRET` | Required with OIDC | Confidential client secret issued by that provider. |
| `OIDC_ALLOWED_SUBJECTS` | Optional with OIDC | Comma-separated exact `sub` values from the configured issuer. |
| `OIDC_ALLOWED_EMAILS` | Optional with OIDC | Comma-separated exact email addresses; requests the email scope and requires a signed ID token with `email_verified: true`. Configure at least one subject or verified email. |

Generate a hash locally from standard input. Enter a passphrase between 12 and 72 bytes.

```bash
read -r -s SIDECAR_PASSWORD
printf '%s\n' "$SIDECAR_PASSWORD" | go run . hash-password
unset SIDECAR_PASSWORD
```

The same subcommand is available with `docker run --rm -i IMAGE hash-password`. Store the hash, the PostgreSQL URL, and optional secrets in a secret manager or Kubernetes Secret. In a Compose `.env` file, keep the bcrypt hash single-quoted to preserve its dollar signs.

### Docker Compose

1. Copy [the environment template](.env.example) to `.env`. Set a DNS name, database credentials, your external OAuth provider configuration (or explicit legacy login hash), and your upstream image. Use the URL-encoded database password in `DATABASE_URL`.
2. Set the upstream's actual flags in [the Compose example](examples/compose.yaml). It shares the sidecar's network namespace and must bind to `127.0.0.1:3000`.
3. Run `docker compose --env-file .env -f examples/compose.yaml up --build`.
4. Terminate public TLS at a reverse proxy and forward the configured host to `127.0.0.1:8080`. Keep public plaintext HTTP restricted to an HTTPS redirect. Disable SSE response buffering, preserve the request path, and allow long-lived connections.

The Compose example publishes only the private sidecar port on host loopback. The PostgreSQL service owns the example's persistent volume.

### Kubernetes

Adapt [the Kubernetes example](examples/kubernetes.yaml) to your cluster. It includes an upstream bound to Pod loopback, the auth container, a database Secret, a ClusterIP Service and ingress policy for port 8080, and a TLS Ingress. Supply the Ingress class and certificate Secret used by your controller. Configure HTTPS redirection and disable SSE response buffering at that controller. For a private PostgreSQL CA, mount the CA read-only and point `sslrootcert` in the database URL to that file. Keep the upstream port off Services, Ingress rules, and host ports.

Run one replica for a stateful upstream until its session routing is defined. Replicating the sidecar shares OAuth state only. An upstream that keeps `Mcp-Session-Id` state in process needs its own shared state or a routing policy that keeps a session on the same upstream.

## Connect a client

For an OAuth-capable MCP client, enter the public `RESOURCE_URL` as its Streamable HTTP server URL. An unauthenticated request yields a Bearer challenge pointing to RFC 9728 Protected Resource Metadata. The metadata points to the issuer, and the client can discover RFC 8414 authorization server metadata at `/.well-known/oauth-authorization-server` with the issuer path appended.

1. The client uses its HTTPS Client ID Metadata Document (CIMD) URL as its client ID when supported. The document must contain that exact `client_id`, a `client_name`, and registered `redirect_uris`. Use `token_endpoint_auth_method: "none"` for CIMD, or explicitly list `"none"` in `token_endpoint_auth_methods_supported` when the client prefers another method. The sidecar negotiates only public-client authorization code with PKCE and optional refresh; additional CIMD capabilities are ignored, not enabled. Confidential-only clients and token requests containing client assertions remain unsupported. DCR registration retains its strict validation.
2. Clients that use dynamic registration can post metadata to the advertised `registration_endpoint`. DCR supports public clients and confidential clients using `client_secret_basic` or `client_secret_post`. Save the returned client information under the discovered issuer. DCR is a compatibility option deprecated in the MCP 2026-07-28 specification.
3. The client requests an authorization code with PKCE S256 and `resource` equal to `RESOURCE_URL`. The consent screen shows the client, registered redirect, and `mcp:access` permission. Sign in using the local administrator or the configured OIDC provider. The redirect contains the issuer and the original state when supplied.
4. The client exchanges the code with the verifier and the same `resource`. A supplied token-request `redirect_uri` must exactly match the authorization request. It then sends `Authorization: Bearer <access_token>` on each MCP request. Refresh requests also include `resource`.

All OAuth clients share the single `mcp:access` scope. It grants access to the operations exposed by the MCP server. A client can use the RFC 7009 revocation endpoint to revoke an access token or its refresh token family.

### Refresh lifetime

In fixed mode, a refresh grant expires `REFRESH_TOKEN_TTL` after issuance. With sliding enabled, each successful refresh rotation can move the idle deadline forward by up to `REFRESH_TOKEN_TTL`, capped by the absolute deadline stored when the grant was issued. Existing fixed grants keep their original deadlines. A refresh request that presents an expired, revoked, or previously rotated token cannot extend a grant. The absolute deadline still requires a new authorization after it passes.

### OIDC login

Register a confidential OIDC client with callback `<ISSUER_URL>/oidc/callback`, including any issuer path. The provider must advertise PKCE S256 and HTTPS authorization, token, and JWKS endpoints. Configure the OAuth provider issuer, client ID, client secret and an explicit subject or verified-email allowlist. The sidecar verifies the ID token signature, issuer, expiry, nonce, and subject. It requires the OIDC client ID as the sole audience and validates the authorized party claim when present. Legacy local login is available only if an administrator explicitly configures a password hash; omit it for external-provider-only authorization. A configured static Bearer credential is independent of browser login.

### Static Bearer authentication

Set `STATIC_BEARER_TOKEN` to a fresh secret, for example a value produced by `openssl rand -hex 32`. Configure the trusted client to send `Authorization: Bearer <configured-secret>` to `RESOURCE_URL`. This credential is independent of OAuth and grants access to the same resource. Rotate it by updating the secret and restarting or replacing the sidecar replicas. To disable static authentication, remove the variable and roll out the change.

## Upstream identity and event subscriptions

Set `UPSTREAM_GRANT_STATUS_TOKEN` on the sidecar and give that same independent secret to the upstream backend for status checks. Route the status endpoint only on the private network when possible.

For a key-authenticated upstream, configure `UPSTREAM_API_KEY` with the
application's own API key and leave `UPSTREAM_GRANT_STATUS_TOKEN` unset.
After validating the client, the sidecar sends only the configured key as
`Authorization: Bearer <key>`. The upstream uses its ordinary API key
authentication. Client-supplied authorization and identity headers are
stripped before forwarding.

Gateway webhook subscriptions for OAuth and static Bearer clients require `EVENTS_ENCRYPTION_KEY` and
`EVENTS_CALLBACK_HOST`. The sidecar verifies the client's callback and
replaces the application-facing webhook destination with its own callback under
`/_mcp/events/` on the public resource origin. Route that path to the sidecar and
allow the sidecar's HTTPS callback host under the application's existing
outbound webhook policy. The application still authenticates through its
original API key and uses its existing event interface. The sidecar validates
application signatures, checks the owning credential before delivery, and
signs the callback for the client. An OAuth grant keeps its subscription after
refresh. Revocation or expiration stops OAuth callbacks. Static subscriptions
and pending approvals belong to the configured static secret. Rotate or remove
it on all replicas to invalidate those subscriptions and handles. Existing direct
application-key subscriptions are handled by the application as usual.

For applications that use a preview-and-confirm tool flow, set
`UPSTREAM_APPROVAL_PREVIEW_TOOLS` to the preview tools and
`UPSTREAM_APPROVAL_ID_FIELDS` to their confirmation ID fields. For example,
use `preview_*` and `confirmation_id` for a service with those tool and field
names. Protected previews use JSON responses. The gateway replaces each
preview ID with an opaque handle bound to its OAuth grant or static Bearer
credential. Confirmations must use that handle. The gateway checks ownership
and restores the original ID before forwarding. The upstream retains its own
permission checks and confirmation rules.

The following header contract is available only for older upstreams that
explicitly enable grant-status authentication without an upstream API key.

On authenticated MCP requests, the sidecar sets `Mcp-Auth-Principal` to a percent-encoded opaque principal and `Mcp-Auth-Grant-Id` to an opaque OAuth grant identifier. The grant ID remains stable through refresh rotation and changes on new authorization. Namespace principals by the configured sidecar issuer if an upstream serves several sidecars. New OIDC principals also include the provider issuer. Static Bearer requests carry the principal `static` and have no grant ID. Treat caller-supplied identity headers as untrusted. The proxy strips the entire `Mcp-Auth-*` request namespace before setting either header.

Persist both header values with an OAuth-backed event subscription. Before delivering an event, check the grant using the upstream credential. A Kubernetes upstream can call the sidecar on `http://127.0.0.1:8080` inside the Pod.

```http
POST /_sidecar/grant-status HTTP/1.1
Authorization: Bearer <upstream-grant-status-token>
Content-Type: application/json

{"grant_id":"<stored-grant-id>"}
```

An active grant returns `active: true`, the same `principal`, and `expires_at` in UTC. Expired, revoked, and unknown grants return `{"active":false}`. Deliver events only after an active response with the stored principal. Suspend delivery on a failed check or database outage. Revoking a refresh token revokes its grant. Revoking an access token ends an access-only grant, while a grant with refresh capability remains active until grant revocation or expiry. The sidecar exposes current state through the query endpoint. Subscription storage and delivery remain with the upstream.

## Security model

- Terminate HTTPS at a trusted proxy and keep port 8080 private. Public endpoint URLs come from configuration, and browser session cookies are always Secure, HttpOnly, SameSite=Lax, and host-only. Forwarded headers have no influence on issuer, client identity, or rate limiting.
- MCP requests accept no browser Origin header or one matching the public resource origin. Login forms check the issuer origin when present and bind each consent request to the browser cookie. Numeric loopback redirect addresses may vary their port per RFC 8252. HTTPS and localhost hostnames use exact matching.
- CIMD fetches require HTTPS and a valid certificate. The sidecar validates every DNS answer, connects to an approved numeric address with TLS verification for the original host, and refuses redirects. Loopback, link-local, special-use ranges, and cloud metadata addresses are blocked. Explicitly trusted CIDRs permit configured private, carrier-grade NAT, or benchmark ranges. The administrator-configured upstream has a separate transport and policy.
- Client secrets, OAuth codes, browser keys, and tokens are stored as digests. Authorization codes live for two minutes, consent sessions for ten minutes, and access tokens for up to fifteen minutes. Refresh tokens rotate at each use. A valid authorization-code or refresh-token replay revokes the related token family. PostgreSQL expires and cleans up old state.
- Outbound MCP requests carry protocol and representation headers. The sidecar removes Authorization, Cookie, proxy identity headers, and request trailers. Upstream cookies, upgrades, and HTTP redirects are blocked. Protect the upstream from direct access at deployment.
- Local login and OAuth enrollment use shared database rate limits. The connection peer is the per-peer key, so clients behind one ingress can share a bucket. Authorization and readiness fail closed when PostgreSQL is unavailable. Already-open streams retain the authorization granted at their start. Configure ingress logs to omit credential headers and authorization query parameters.

## Troubleshooting

| Symptom | Check |
| --- | --- |
| `401 Unauthorized` or a discovery loop | Read the challenge's `resource_metadata` URL and confirm that both metadata endpoints are reachable over HTTPS. Use the current access token and the same resource where it was issued. |
| `invalid_target` | Send the advertised public resource in the authorization, code exchange, and refresh requests. Check host, path, port, and trailing slash. |
| `invalid_client` or missing registration | Check the sidecar log's `reason` for CIMD DNS, address policy, TLS, timeout, response, and metadata failures. Registration using DCR requires `ENABLE_DCR=true`. |
| Redirect rejected | Match the registered redirect URI, including its path and query. Use HTTPS or an HTTP loopback callback. |
| `invalid_grant` | Check the PKCE verifier, expiration, and client binding. Start a fresh authorization after replay or revocation. Refresh clients should serialize rotation. |
| Local login returns `429` | Wait for `Retry-After`. Traffic arriving via one ingress may share a rate limit. |
| OIDC login returns `503` | Check discovery, HTTPS and certificate trust, and S256 support. Local login continues to work if the database is reachable. |
| `/readyz` returns `503` | Check database reachability, TLS settings, user permissions, and database availability. `/healthz` only checks that the process serves HTTP. |
| MCP requests return `502` or SSE stalls | Check the sidecar log's upstream failure category, the private listener, and ingress response buffering. The upstream has 30 seconds to send response headers. Diagnostic logs omit URLs, credentials, and payloads. |

## Develop

Use Go 1.27.5 or later and a dedicated test database. The integration suite clears and recreates sidecar tables in `TEST_DATABASE_URL`.

```bash
docker run --rm -d --name mcp-auth-sidecar-test-db \
  -p 127.0.0.1:55432:5432 -e POSTGRES_PASSWORD=synthetic-test-password \
  -e POSTGRES_DB=sidecar_test postgres:17-alpine
export TEST_DATABASE_URL='postgres://postgres:synthetic-test-password@127.0.0.1:55432/sidecar_test?sslmode=disable'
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
docker stop mcp-auth-sidecar-test-db
```

CI runs source and PostgreSQL checks and runs Docker smoke tests on native Linux amd64 and arm64 GitHub runners. The manual Release workflow accepts a version or a patch, minor, or major bump. Use a SemVer core version with an optional prerelease suffix so the version maps directly to a GHCR tag. Release runs the full tests, pushes the platform images by digest, smoke tests each digest, verifies the multi-platform index, then publishes the version tag and GitHub Release.

## Specifications

- [MCP Authorization 2026-07-28](https://modelcontextprotocol.io/specification/2026-07-28/basic/authorization)
- [OAuth 2.1](https://datatracker.ietf.org/doc/draft-ietf-oauth-v2-1/) and [OAuth security best current practice](https://www.rfc-editor.org/rfc/rfc9700)
- [Protected Resource Metadata (RFC 9728)](https://www.rfc-editor.org/rfc/rfc9728), [Authorization Server Metadata (RFC 8414)](https://www.rfc-editor.org/rfc/rfc8414), and [Authorization Server Issuer Identification (RFC 9207)](https://www.rfc-editor.org/rfc/rfc9207)
- [Client ID Metadata Documents](https://datatracker.ietf.org/doc/draft-ietf-oauth-client-id-metadata-document/) and [Dynamic Client Registration (RFC 7591)](https://www.rfc-editor.org/rfc/rfc7591)
- [PKCE (RFC 7636)](https://www.rfc-editor.org/rfc/rfc7636), [Resource Indicators (RFC 8707)](https://www.rfc-editor.org/rfc/rfc8707), and [Token Revocation (RFC 7009)](https://www.rfc-editor.org/rfc/rfc7009)

When configuring OIDC, at least one exact subject or verified email is required. Email matching is opt-in, case-sensitive, and requires an affirmative signed `email_verified` claim. Grant identity remains the verified issuer and subject. If no password hash is configured, local login is disabled both in the UI and at the endpoint.


## Dedicated shared database

Set `DATABASE_SHARED=true` and point each sidecar at the same new PostgreSQL
database. Keep the exact same `ISSUER_URL` and `RESOURCE_URL` values on all
replicas of a service. Assign a different pair to every distinct protected
resource. All replicas share one set of tables and serialize schema creation.
Browser sessions, authorization codes and grants retain the issuer and resource
binding. Access and refresh tokens inherit that binding from their family.
Registered clients, CIMD cache entries and rate-limit buckets use keys scoped to
the pair. Expiry cleanup runs within the same scope.

The database marker rejects sharing-mode mismatches in binaries that support
this option. Only deploy shared-capable binaries against the shared database.
PostgreSQL credentials are trusted for the entire authentication database.
Provision a dedicated role with access to this database and keep its credentials
away from the business containers. For cutover, rollback and retirement, see
[the deployment guide](docs/shared-database-cutover.md).
