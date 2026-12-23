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

Use environment variables for the binary and container. Supply a dedicated PostgreSQL database or schema with privileges to create and use the sidecar's tables and indexes. The sidecar uses GORM for all database access. At startup, replicas lock a PostgreSQL row while creating any missing tables. Sidecar replicas should use the same database, public URLs, and credentials.

| Variable | Default | Purpose |
| --- | --- | --- |
| `DATABASE_URL` | Required | PostgreSQL URL, including explicit `sslmode`. Use `verify-full` with a trusted database CA in production. `disable` is available for isolated development. |
| `ISSUER_URL` | Required | Canonical public HTTPS issuer, for example `https://mcp.example.com` or `https://mcp.example.com/auth`. Omit the trailing slash. |
| `RESOURCE_URL` | Required | Canonical public HTTPS MCP endpoint, for example `https://mcp.example.com/mcp`. Match the client connection URL, including any trailing slash in the resource path. |
| `UPSTREAM_URL` | `http://127.0.0.1:3000/mcp` | Private MCP endpoint. For a standalone service, use an administrator-controlled private HTTP or HTTPS address. |
| `LISTEN_ADDR` | `:8080` | Private HTTP bind address. |
| `ADMIN_USERNAME` | `admin` | Local administrator username. |
| `ADMIN_PASSWORD_HASH` | Required | Bcrypt hash with cost 12 through 16. |
| `ENABLE_DCR` | `true` | Advertise and accept RFC 7591 dynamic client registration. Turn this off after registration if all clients already have a client ID. |
| `MAX_REQUEST_BYTES` | `8388608` | Maximum inbound MCP request body, up to 64 MiB. |
| `STATIC_BEARER_TOKEN` | Disabled | Independent static credential for trusted clients that can set an Authorization header. Supply a randomly generated, URL-safe value of at least 32 characters. |
| `CIMD_TRUSTED_CIDRS` | Empty | Comma-separated CIDRs for trusted private or synthetic CIMD destination addresses, such as a controlled Fake-IP range. |
| `OIDC_ISSUER_URL` | Disabled | Optional OIDC provider's exact HTTPS issuer. |
| `OIDC_CLIENT_ID` | Required with OIDC | Client ID issued by the OIDC provider to the sidecar. |
| `OIDC_CLIENT_SECRET` | Required with OIDC | Confidential client secret issued by that provider. |
| `OIDC_ALLOWED_SUBJECTS` | Required with OIDC | Comma-separated exact `sub` values from the configured issuer. |

Generate a hash locally from standard input. Enter a passphrase between 12 and 72 bytes.

```bash
read -r -s SIDECAR_PASSWORD
printf '%s\n' "$SIDECAR_PASSWORD" | go run . hash-password
unset SIDECAR_PASSWORD
```

The same subcommand is available with `docker run --rm -i IMAGE hash-password`. Store the hash, the PostgreSQL URL, and optional secrets in a secret manager or Kubernetes Secret. In a Compose `.env` file, keep the bcrypt hash single-quoted to preserve its dollar signs.

### Docker Compose

1. Copy [the environment template](.env.example) to `.env`. Set a DNS name, database credentials, your local administrator hash, and your upstream image. Use the URL-encoded database password in `DATABASE_URL`.
2. Set the upstream's actual flags in [the Compose example](examples/compose.yaml). It shares the sidecar's network namespace and must bind to `127.0.0.1:3000`.
3. Run `docker compose --env-file .env -f examples/compose.yaml up --build`.
4. Terminate public TLS at a reverse proxy and forward the configured host to `127.0.0.1:8080`. Keep public plaintext HTTP restricted to an HTTPS redirect. Disable SSE response buffering, preserve the request path, and allow long-lived connections.

The Compose example publishes only the private sidecar port on host loopback. The PostgreSQL service owns the example's persistent volume.

### Kubernetes

Adapt [the Kubernetes example](examples/kubernetes.yaml) to your cluster. It includes an upstream bound to Pod loopback, the auth container, a database Secret, a ClusterIP Service and ingress policy for port 8080, and a TLS Ingress. Supply the Ingress class and certificate Secret used by your controller. Configure HTTPS redirection and disable SSE response buffering at that controller. For a private PostgreSQL CA, mount the CA read-only and point `sslrootcert` in the database URL to that file. Keep the upstream port off Services, Ingress rules, and host ports.

Run one replica for a stateful upstream until its session routing is defined. Replicating the sidecar shares OAuth state only. An upstream that keeps `Mcp-Session-Id` state in process needs its own shared state or a routing policy that keeps a session on the same upstream.

## Connect a client

For an OAuth-capable MCP client, enter the public `RESOURCE_URL` as its Streamable HTTP server URL. An unauthenticated request yields a Bearer challenge pointing to RFC 9728 Protected Resource Metadata. The metadata points to the issuer, and the client can discover RFC 8414 authorization server metadata at `/.well-known/oauth-authorization-server` with the issuer path appended.

1. The client uses its HTTPS Client ID Metadata Document (CIMD) URL as its client ID when supported. The document must contain that exact `client_id`, a `client_name`, and registered `redirect_uris`. Use `token_endpoint_auth_method: "none"` for CIMD and include `refresh_token` in `grant_types` to request refresh capability.
2. Clients that use dynamic registration can post metadata to the advertised `registration_endpoint`. DCR supports public clients and confidential clients using `client_secret_basic` or `client_secret_post`. Save the returned client information under the discovered issuer. DCR is a compatibility option deprecated in the MCP 2026-07-28 specification.
3. The client requests an authorization code with PKCE S256 and `resource` equal to `RESOURCE_URL`. The consent screen shows the client, registered redirect, and `mcp:access` permission. Sign in using the local administrator or the configured OIDC provider. The redirect contains the issuer and the original state when supplied.
4. The client exchanges the code with the verifier and the same `resource`. A supplied token-request `redirect_uri` must exactly match the authorization request. It then sends `Authorization: Bearer <access_token>` on each MCP request. Refresh requests also include `resource`.

All OAuth clients share the single `mcp:access` scope. It grants access to the operations exposed by the MCP server. A client can use the RFC 7009 revocation endpoint to revoke an access token or its refresh token family.

### OIDC login

Register a confidential OIDC client with callback `<ISSUER_URL>/oidc/callback`, including any issuer path. The provider must advertise PKCE S256 and HTTPS authorization, token, and JWKS endpoints. Set the four OIDC environment variables and allow only the provider's immutable subject IDs. The sidecar verifies the ID token signature, issuer, expiry, nonce, and subject. It requires the OIDC client ID as the sole audience and validates the authorized party claim when present. Local password login remains available during an OIDC outage.

### Static Bearer authentication

Set `STATIC_BEARER_TOKEN` to a fresh secret, for example a value produced by `openssl rand -hex 32`. Configure the trusted client to send `Authorization: Bearer <configured-secret>` to `RESOURCE_URL`. This credential is independent of OAuth and grants access to the same resource. Rotate it by updating the secret and restarting or replacing the sidecar replicas. To disable static authentication, remove the variable and roll out the change.

## Security model

- Terminate HTTPS at a trusted proxy and keep port 8080 private. Public endpoint URLs come from configuration, and browser session cookies are always Secure, HttpOnly, SameSite=Lax, and host-only. Forwarded headers have no influence on issuer, client identity, or rate limiting.
- MCP requests accept no browser Origin header or one matching the public resource origin. Login forms check the issuer origin when present and bind each consent request to the browser cookie. Numeric loopback redirect addresses may vary their port per RFC 8252. HTTPS and localhost hostnames use exact matching.
- CIMD fetches require HTTPS and a valid certificate. The sidecar validates every DNS answer, connects to an approved numeric address with TLS verification for the original host, and refuses redirects. Loopback, link-local, special-use ranges, and cloud metadata addresses are blocked. Explicitly trusted CIDRs permit configured private, carrier-grade NAT, or benchmark ranges. The administrator-configured upstream has a separate transport and policy.
- Client secrets, OAuth codes, browser keys, and tokens are stored as digests. Authorization codes live for two minutes, consent sessions for ten minutes, and access tokens for up to fifteen minutes. Refresh grants have a maximum thirty-day lifetime and rotate at each use. A valid authorization-code or refresh-token replay revokes the related token family. PostgreSQL expires and cleans up old state.
- Outbound MCP requests carry protocol and representation headers. The sidecar removes Authorization, Cookie, proxy identity headers, and request trailers. Upstream cookies, upgrades, and HTTP redirects are blocked. Protect the upstream from direct access at deployment.
- Local login and OAuth enrollment use shared database rate limits. The connection peer is the per-peer key, so clients behind one ingress can share a bucket. Authorization and readiness fail closed when PostgreSQL is unavailable. Already-open streams retain the authorization granted at their start. Configure ingress logs to omit credential headers and authorization query parameters.

## Troubleshooting

| Symptom | Check |
| --- | --- |
| `401 Unauthorized` or a discovery loop | Read the challenge's `resource_metadata` URL and confirm that both metadata endpoints are reachable over HTTPS. Use the current access token and the same resource where it was issued. |
| `invalid_target` | Send the advertised public resource in the authorization, code exchange, and refresh requests. Check host, path, port, and trailing slash. |
| `invalid_client` or missing registration | Check CIMD HTTPS reachability, the document's exact ID, JSON, and the DNS policy. Registration using DCR requires `ENABLE_DCR=true`. |
| Redirect rejected | Match the registered redirect URI, including its path and query. Use HTTPS or an HTTP loopback callback. |
| `invalid_grant` | Check the PKCE verifier, expiration, and client binding. Start a fresh authorization after replay or revocation. Refresh clients should serialize rotation. |
| Local login returns `429` | Wait for `Retry-After`. Traffic arriving via one ingress may share a rate limit. |
| OIDC login returns `503` | Check discovery, HTTPS and certificate trust, and S256 support. Local login continues to work if the database is reachable. |
| `/readyz` returns `503` | Check database reachability, TLS settings, user permissions, and database availability. `/healthz` only checks that the process serves HTTP. |
| MCP requests return `502` or SSE stalls | Check the private upstream URL and listener, disable response buffering at the ingress, and allow long-lived client streams. The upstream has 30 seconds to send response headers. |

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
