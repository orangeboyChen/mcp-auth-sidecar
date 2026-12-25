# Shared MCP authentication database cutover

## Provision and deploy

1. Back up the current authentication databases and the native grant tables.
   Keep the old configuration and database credentials available for rollback.
2. Add one entry to the existing PostgreSQL `initdb.sh` provisioning flow.
   The existing helper creates the unprivileged login and its database.

   ```sh
   ensure_app_database "mcp_auth" "mcp_auth_app" "$MCP_AUTH_DB_PASSWORD"
   ```

   Source the password from the PostgreSQL Secret using the existing mechanism.
   Keep each business database and its credentials. Do not remove the old
   provisioning entries during cutover. Verify that the new database is empty
   and that only intended authentication components can use its role.
3. Upgrade the sidecar image to a version with shared database support before
   pointing any deployment at `mcp_auth`. Set `DATABASE_SHARED=true` and use
   the shared DSN on every sidecar replica. Keep a consistent public issuer and
   resource on each service's replicas. Preserve each service's OIDC owner,
   allowed callback ranges and auth endpoints. For native-to-sidecar transitions,
   register the sidecar's browser redirect URI (`ISSUER_URL` plus
   `/oidc/callback`) with Dex and use the verified owner subject. Firebase and Flux only need
   changes to their existing sidecar configuration and DSNs.
4. Deploy the updated Relay, Xunji, Mail and Race applications with their
   sidecar configuration documented in their repositories. Keep backend
   endpoints protected. For Relay and Mail, route the grant-status endpoint
   over the private link and verify both sides have the two independent
   transport credentials. Quiesce and replace native event workers before
   starting sidecar-mode workers so software with different authentication
   settings cannot claim the same deliveries during rollout.
5. Confirm readiness, protected-resource discovery, authentication and
   `tools/list`. Reauthorize each OAuth client against the new sidecar.
   Recreate and verify Relay `workout.created` and Mail `email.received`
   subscriptions under the new grants, including successful signed callbacks
   and delivery after a token refresh. Confirm direct business keys and
   mailbox permissions independently. Existing Firebase and Flux static
   credentials use their existing sidecar configuration.

Old OAuth credentials cannot authorize against the new database. The cutover
does not import them or rewrite business subscriptions, previews or
confirmations. Existing business retention policies continue to apply. Resume
new OAuth subscriptions and confirmations with the new authority.

## Roll back

Stop the replacement event workers before restoring the old OAuth routes and
configuration. For Firebase and Flux, restore the previous sidecar DSN and
disable shared mode together. For the four business services, restore the
previous native OAuth configuration and database. The old clients may still
need to reconnect or recreate expired subscriptions. The new shared database
can remain in place while investigating the rollback.

## Review after the rollback window

Leave old tables and databases in place until new authorization, refresh and
event delivery have been verified across replicas, and a backup can be
restored. Perform retirement as a separate approved change. Check the target
database and schema before each command. The table names below use the default
`public` schema. Use the separately verified schema for custom deployments.
A missing table can mean the legacy mode was never deployed.

| Service | Native client OAuth state eligible for retirement |
| --- | --- |
| Relay | `public.relay_mcp_grants` |
| Xunji | `public.xunji_oauth_grants` and any legacy application-owned `DATA_DIR/oauth.db` after confirming it is no longer mounted or used |
| Mail | `public.mail_mcp_oauth_grants` |
| Race | `public.race_mcp_grants`, if native OAuth ran before sidecar cutover |

Connect separately to each service's legacy database. Run the corresponding
read-only inspection and verify the table is the native client OAuth table.

```sql
SELECT current_database(), current_user, current_schema();
SELECT to_regclass('public.relay_mcp_grants');       -- Relay
SELECT to_regclass('public.xunji_oauth_grants');     -- Xunji
SELECT to_regclass('public.mail_mcp_oauth_grants');  -- Mail
SELECT to_regclass('public.race_mcp_grants');       -- Race
```

After approval, run only the matching `DROP TABLE` inside a transaction in
each confirmed legacy database. Use `RESTRICT` to fail if anything still
depends on it.

```sql
BEGIN;
SET LOCAL lock_timeout = '5s';
-- Select exactly one matching statement after checking the connection.
-- DROP TABLE public.relay_mcp_grants RESTRICT;
-- DROP TABLE public.xunji_oauth_grants RESTRICT;
-- DROP TABLE public.mail_mcp_oauth_grants RESTRICT;
-- DROP TABLE public.race_mcp_grants RESTRICT;
ROLLBACK;
-- Replace ROLLBACK with COMMIT for the separately approved retirement.
```

Keep Relay's `relay_workout_subscriptions` and `relay_workout_deliveries`.
Keep Xunji's `xunji_custom_movements`, `xunji_pending_previews` and
`xunji_upstream_quota`. Keep Mail's `mail_mcp_provider_tokens`, mailbox
accounts, confirmation records, business API-key state, Passkeys, subscriptions,
targets, checkpoints and outbox. Provider OAuth for mail servers is separate
from MCP client authentication.

Firebase's old database is `firebase-mcp-auth` (role
`firebase_mcp_auth_app`). Flux's old database is `flux-mcp-auth` (role
`flux_mcp_auth_app`). Verify connection inventory, take final backups, and
remove only their legacy provisioning entries from the existing script and
retire the corresponding secrets after the rollback window. Verify those
databases and roles are dedicated to the retired sidecars. Connect to a
maintenance database on the correct PostgreSQL instance and check active
connections without inspecting queries or credentials.

```sql
SELECT datname, pg_get_userbyid(datdba) AS owner
FROM pg_database
WHERE datname IN ('firebase-mcp-auth', 'flux-mcp-auth', 'mcp_auth');

SELECT datname, usename, count(*) AS connections
FROM pg_stat_activity
WHERE datname IN ('firebase-mcp-auth', 'flux-mcp-auth')
GROUP BY datname, usename;

-- Run separately, after review and only with zero clients.
-- DROP DATABASE "firebase-mcp-auth";
-- DROP DATABASE "flux-mcp-auth";
-- Drop the two legacy roles only after verifying they own or serve no
-- other objects, databases, or grants.
-- DROP ROLE firebase_mcp_auth_app;
-- DROP ROLE flux_mcp_auth_app;
```
