# Shared authentication database cutover

1. Provision a fresh PostgreSQL database for authentication state. Use a role
   dedicated to that database and restrict its credentials to authentication
   components. Back up the previous authorization state for rollback.
2. Update each sidecar to a build that scopes PostgreSQL state by issuer and
   resource. Set `DATABASE_URL` to the shared database. Use the same issuer
   and resource on replicas of one service and a distinct pair for each
   independently protected resource.
3. Check gateway readiness and protected-resource metadata. Reauthorize
   OAuth clients and verify access, refresh, revocation, and any event
   subscriptions with synthetic traffic before opening production traffic.

The new database starts with fresh authorization state. Reauthorize clients
and recreate subscriptions through the application. When using upstream API
key authentication, retire any subscriptions that still target an old
callback using the application's unsubscribe or administrative procedure.
Retain old state until recovery and rollback requirements are met.

To roll back, restore the previous gateway configuration, routing, and
database connection together. Verify the restored configuration before
resuming traffic. Retire old authorization state only after reviewing
database ownership, confirming it has no active consumers, and testing
restoration from a backup.
