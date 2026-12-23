CREATE TABLE IF NOT EXISTS oauth_clients (
    id text PRIMARY KEY,
    name text NOT NULL,
    redirects text[] NOT NULL,
    auth_method text NOT NULL,
    secret_hash text NOT NULL,
    refresh boolean NOT NULL
);

CREATE TABLE IF NOT EXISTS cimd_cache (
    id text PRIMARY KEY,
    document bytea NOT NULL,
    expires_at timestamptz NOT NULL
);

CREATE TABLE IF NOT EXISTS browser_sessions (
    id text PRIMARY KEY,
    browser_hash text NOT NULL,
    issuer text NOT NULL,
    resource text NOT NULL,
    client_id text NOT NULL,
    client_name text NOT NULL,
    redirect_uri text NOT NULL,
    client_state text NOT NULL,
    challenge text NOT NULL,
    refresh boolean NOT NULL,
    oidc_state_hash text NOT NULL DEFAULT '',
    expires_at timestamptz NOT NULL DEFAULT (now() + interval '10 minutes')
);

CREATE TABLE IF NOT EXISTS authorization_codes (
    code_hash text PRIMARY KEY,
    client_id text NOT NULL,
    issuer text NOT NULL,
    resource text NOT NULL,
    redirect_uri text NOT NULL,
    challenge text NOT NULL,
    subject text NOT NULL,
    refresh boolean NOT NULL,
    family text NOT NULL DEFAULT '',
    expires_at timestamptz NOT NULL DEFAULT (now() + interval '2 minutes')
);

CREATE TABLE IF NOT EXISTS token_families (
    id text PRIMARY KEY,
    client_id text NOT NULL,
    issuer text NOT NULL,
    resource text NOT NULL,
    subject text NOT NULL,
    revoked boolean NOT NULL DEFAULT false,
    expires_at timestamptz NOT NULL DEFAULT (now() + interval '30 days')
);

CREATE TABLE IF NOT EXISTS access_tokens (
    token_hash text PRIMARY KEY,
    family text NOT NULL REFERENCES token_families(id) ON DELETE CASCADE,
    expires_at timestamptz NOT NULL DEFAULT (now() + interval '15 minutes')
);

CREATE TABLE IF NOT EXISTS refresh_tokens (
    token_hash text PRIMARY KEY,
    family text NOT NULL REFERENCES token_families(id) ON DELETE CASCADE,
    used boolean NOT NULL DEFAULT false
);

CREATE TABLE IF NOT EXISTS rate_limits (
    bucket text PRIMARY KEY,
    window_start timestamptz NOT NULL,
    attempts integer NOT NULL
);

CREATE INDEX IF NOT EXISTS cimd_cache_expiry ON cimd_cache(expires_at);
CREATE INDEX IF NOT EXISTS browser_sessions_expiry ON browser_sessions(expires_at);
CREATE INDEX IF NOT EXISTS authorization_codes_expiry ON authorization_codes(expires_at);
CREATE INDEX IF NOT EXISTS token_families_expiry ON token_families(expires_at);
CREATE INDEX IF NOT EXISTS access_tokens_expiry ON access_tokens(expires_at);
CREATE INDEX IF NOT EXISTS access_tokens_family ON access_tokens(family);
CREATE INDEX IF NOT EXISTS refresh_tokens_family ON refresh_tokens(family);
CREATE INDEX IF NOT EXISTS rate_limits_expiry ON rate_limits(window_start);
