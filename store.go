package main

import (
	"context"
	_ "embed"
	"errors"
	"net/url"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
)

//go:embed schema.sql
var schema string

var errGrant = errors.New("invalid grant")

type store struct{ pool *pgxpool.Pool }

type client struct {
	id, name, method, secretHash string
	redirects                    []string
	refresh                      bool
}

type browserSession struct {
	id, browser, issuer, resource, client, name, redirect, state, challenge, oidcState string
	refresh                                                                            bool
}

type tokenPair struct {
	Access    string `json:"access_token"`
	Refresh   string `json:"refresh_token,omitempty"`
	Type      string `json:"token_type"`
	ExpiresIn int    `json:"expires_in"`
	Scope     string `json:"scope"`
}

func openStore(ctx context.Context, dsn string) (*store, error) {
	u, err := url.Parse(dsn)
	if err != nil || (u.Scheme != "postgres" && u.Scheme != "postgresql") {
		return nil, errors.New("DATABASE_URL must be a PostgreSQL URL")
	}
	switch u.Query().Get("sslmode") {
	case "disable", "require", "verify-ca", "verify-full":
	default:
		return nil, errors.New("DATABASE_URL requires an explicit sslmode")
	}
	cfg, err := pgxpool.ParseConfig(dsn)
	if err != nil {
		return nil, errors.New("invalid DATABASE_URL")
	}
	cfg.ConnConfig.ConnectTimeout = 5 * time.Second
	pool, err := pgxpool.NewWithConfig(ctx, cfg)
	if err != nil {
		return nil, err
	}
	db := &store{pool: pool}
	if err := db.migrate(ctx); err != nil {
		pool.Close()
		return nil, err
	}
	return db, nil
}

func (db *store) migrate(ctx context.Context) error {
	return pgx.BeginTxFunc(ctx, db.pool, pgx.TxOptions{IsoLevel: pgx.ReadCommitted}, func(tx pgx.Tx) error {
		// Serialize catalog changes across replicas before executing any DDL.
		if _, err := tx.Exec(ctx, "SELECT pg_advisory_xact_lock(608413320313071920)"); err != nil {
			return err
		}
		_, err := tx.Exec(ctx, schema)
		return err
	})
}

func (db *store) putClient(ctx context.Context, c client) error {
	_, err := db.pool.Exec(ctx, `INSERT INTO oauth_clients
  (id, name, redirects, auth_method, secret_hash, refresh) VALUES ($1,$2,$3,$4,$5,$6)`,
		c.id, c.name, c.redirects, c.method, c.secretHash, c.refresh)
	return err
}

func (db *store) client(ctx context.Context, id string) (client, error) {
	c := client{id: id}
	err := db.pool.QueryRow(ctx, `SELECT name, redirects, auth_method, secret_hash, refresh
  FROM oauth_clients WHERE id=$1`, id).Scan(&c.name, &c.redirects, &c.method, &c.secretHash, &c.refresh)
	return c, err
}

func (db *store) cachedDocument(ctx context.Context, key string) ([]byte, error) {
	var body []byte
	err := db.pool.QueryRow(ctx, `SELECT document FROM cimd_cache WHERE id=$1 AND expires_at>now()`, key).Scan(&body)
	return body, err
}

func (db *store) cacheDocument(ctx context.Context, key string, body []byte, seconds int) error {
	_, err := db.pool.Exec(ctx, `INSERT INTO cimd_cache (id, document, expires_at)
  VALUES ($1,$2,now()+make_interval(secs => $3)) ON CONFLICT (id) DO UPDATE
  SET document=excluded.document, expires_at=excluded.expires_at`, key, body, seconds)
	return err
}

func (db *store) startSession(ctx context.Context, s browserSession) error {
	_, err := db.pool.Exec(ctx, `INSERT INTO browser_sessions
  (id, browser_hash, issuer, resource, client_id, client_name, redirect_uri, client_state, challenge, refresh)
  VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10)`, digest(s.id), digest(s.browser), s.issuer, s.resource,
		s.client, s.name, s.redirect, s.state, s.challenge, s.refresh)
	return err
}

func (db *store) session(ctx context.Context, s browserSession) (browserSession, error) {
	err := db.pool.QueryRow(ctx, `SELECT client_id,client_name,redirect_uri,client_state,challenge,oidc_state_hash,refresh
  FROM browser_sessions WHERE id=$1 AND browser_hash=$2 AND issuer=$3 AND resource=$4 AND expires_at>now()`,
		digest(s.id), digest(s.browser), s.issuer, s.resource).
		Scan(&s.client, &s.name, &s.redirect, &s.state, &s.challenge, &s.oidcState, &s.refresh)
	return s, err
}

func (db *store) setOIDCState(ctx context.Context, s browserSession, state string) error {
	result, err := db.pool.Exec(ctx, `UPDATE browser_sessions SET oidc_state_hash=$3
  WHERE id=$1 AND browser_hash=$2 AND expires_at>now()`, digest(s.id), digest(s.browser), digest(state))
	if err == nil && result.RowsAffected() != 1 {
		return pgx.ErrNoRows
	}
	return err
}

func (db *store) finishSession(ctx context.Context, s browserSession, subject, code string) error {
	return pgx.BeginFunc(ctx, db.pool, func(tx pgx.Tx) error {
		result, err := tx.Exec(ctx, `DELETE FROM browser_sessions WHERE id=$1 AND browser_hash=$2
   AND issuer=$3 AND resource=$4 AND expires_at>now() AND ($5='' OR oidc_state_hash=$5)`,
			digest(s.id), digest(s.browser), s.issuer, s.resource, s.oidcState)
		if err != nil {
			return err
		}
		if result.RowsAffected() != 1 {
			return pgx.ErrNoRows
		}
		if code == "" {
			return nil
		}
		_, err = tx.Exec(ctx, `INSERT INTO authorization_codes
   (code_hash,client_id,issuer,resource,redirect_uri,challenge,subject,refresh)
   VALUES ($1,$2,$3,$4,$5,$6,$7,$8)`, digest(code), s.client, s.issuer, s.resource, s.redirect, s.challenge, subject, s.refresh)
		return err
	})
}

func (db *store) redeemCode(ctx context.Context, code, id, issuer, resource, redirect, proof string) (tokenPair, error) {
	var pair tokenPair
	var reused bool
	err := pgx.BeginTxFunc(ctx, db.pool, pgx.TxOptions{IsoLevel: pgx.ReadCommitted}, func(tx pgx.Tx) error {
		hash := digest(code)
		var subject, family string
		var refresh bool
		err := tx.QueryRow(ctx, `SELECT subject, refresh, family FROM authorization_codes
   WHERE code_hash=$1 AND client_id=$2 AND issuer=$3 AND resource=$4
   AND ($5='' OR redirect_uri=$5) AND challenge=$6 AND expires_at>now()
   FOR UPDATE`, hash, id, issuer, resource, redirect, proof).Scan(&subject, &refresh, &family)
		if errors.Is(err, pgx.ErrNoRows) {
			return errGrant
		}
		if err != nil {
			return err
		}
		if family != "" {
			reused = true
			_, err := tx.Exec(ctx, "UPDATE token_families SET revoked=true WHERE id=$1", family)
			return err
		}
		family = randomValue()
		if _, err := tx.Exec(ctx, `INSERT INTO token_families (id,client_id,issuer,resource,subject,expires_at)
   VALUES ($1,$2,$3,$4,$5,now()+CASE WHEN $6 THEN interval '30 days' ELSE interval '15 minutes' END)`,
			family, id, issuer, resource, subject, refresh); err != nil {
			return err
		}
		if _, err := tx.Exec(ctx, "UPDATE authorization_codes SET family=$2 WHERE code_hash=$1", hash, family); err != nil {
			return err
		}
		pair, err = issueTokens(ctx, tx, family, refresh)
		return err
	})
	if err == nil && reused {
		err = errGrant
	}
	return pair, err
}

func issueTokens(ctx context.Context, tx pgx.Tx, family string, refresh bool) (tokenPair, error) {
	pair := tokenPair{Access: randomValue(), Type: "Bearer", Scope: scope}
	if err := tx.QueryRow(ctx, `INSERT INTO access_tokens (token_hash,family,expires_at)
  SELECT $1,id,least(now()+interval '15 minutes',expires_at) FROM token_families WHERE id=$2
  RETURNING ceil(extract(epoch FROM expires_at-now()))::integer`, digest(pair.Access), family).Scan(&pair.ExpiresIn); err != nil {
		return tokenPair{}, err
	}
	if refresh {
		pair.Refresh = randomValue()
		if _, err := tx.Exec(ctx, "INSERT INTO refresh_tokens (token_hash,family) VALUES ($1,$2)", digest(pair.Refresh), family); err != nil {
			return tokenPair{}, err
		}
	}
	return pair, nil
}

func (db *store) rotate(ctx context.Context, token, id, issuer, resource string) (tokenPair, error) {
	var pair tokenPair
	var reused bool
	err := pgx.BeginTxFunc(ctx, db.pool, pgx.TxOptions{IsoLevel: pgx.ReadCommitted}, func(tx pgx.Tx) error {
		hash := digest(token)
		var family string
		// Lock the family first. Read the refresh row in a separate statement so a
		// waiter sees rotation by the previous lock holder at READ COMMITTED.
		err := tx.QueryRow(ctx, `SELECT f.id FROM token_families f JOIN refresh_tokens r ON r.family=f.id
   WHERE r.token_hash=$1 AND f.client_id=$2 AND f.issuer=$3 AND f.resource=$4
   AND NOT f.revoked AND f.expires_at>now() FOR UPDATE OF f`, hash, id, issuer, resource).Scan(&family)
		if errors.Is(err, pgx.ErrNoRows) {
			return errGrant
		}
		if err != nil {
			return err
		}
		if err := tx.QueryRow(ctx, "SELECT used FROM refresh_tokens WHERE token_hash=$1", hash).Scan(&reused); err != nil {
			return err
		}
		if reused {
			_, err := tx.Exec(ctx, "UPDATE token_families SET revoked=true WHERE id=$1", family)
			return err
		}
		if _, err := tx.Exec(ctx, "UPDATE refresh_tokens SET used=true WHERE token_hash=$1", hash); err != nil {
			return err
		}
		pair, err = issueTokens(ctx, tx, family, true)
		return err
	})
	if err == nil && reused {
		err = errGrant
	}
	return pair, err
}

func (db *store) revoke(ctx context.Context, token, id, issuer, resource string) error {
	return pgx.BeginFunc(ctx, db.pool, func(tx pgx.Tx) error {
		if _, err := tx.Exec(ctx, `UPDATE token_families f SET revoked=true FROM refresh_tokens r
   WHERE r.token_hash=$1 AND r.family=f.id AND f.client_id=$2 AND f.issuer=$3 AND f.resource=$4`,
			digest(token), id, issuer, resource); err != nil {
			return err
		}
		_, err := tx.Exec(ctx, `DELETE FROM access_tokens a USING token_families f
   WHERE a.token_hash=$1 AND a.family=f.id AND f.client_id=$2 AND f.issuer=$3 AND f.resource=$4`,
			digest(token), id, issuer, resource)
		return err
	})
}

func (db *store) validAccess(ctx context.Context, token, issuer, resource string) (bool, error) {
	var valid bool
	err := db.pool.QueryRow(ctx, `SELECT EXISTS (SELECT 1 FROM access_tokens a JOIN token_families f ON a.family=f.id
  WHERE a.token_hash=$1 AND f.issuer=$2 AND f.resource=$3 AND NOT f.revoked
  AND a.expires_at>now() AND f.expires_at>now())`, digest(token), issuer, resource).Scan(&valid)
	return valid, err
}

func (db *store) allow(ctx context.Context, bucket string, perMinute int) (bool, error) {
	var marker int
	err := db.pool.QueryRow(ctx, `INSERT INTO rate_limits (bucket,window_start,attempts)
  VALUES ($1,now(),1)
  ON CONFLICT (bucket) DO UPDATE SET
   attempts=CASE WHEN rate_limits.window_start<=now()-interval '1 minute' THEN 1 ELSE rate_limits.attempts+1 END,
   window_start=CASE WHEN rate_limits.window_start<=now()-interval '1 minute' THEN now() ELSE rate_limits.window_start END
  WHERE rate_limits.attempts<$2 OR rate_limits.window_start<=now()-interval '1 minute' RETURNING 1`, bucket, perMinute).Scan(&marker)
	if errors.Is(err, pgx.ErrNoRows) {
		return false, nil
	}
	return err == nil, err
}

func (db *store) cleanup(ctx context.Context) error {
	_, err := db.pool.Exec(ctx, `
  DELETE FROM token_families WHERE expires_at<=now();
  DELETE FROM access_tokens WHERE expires_at<=now();
  DELETE FROM authorization_codes WHERE expires_at<=now();
  DELETE FROM browser_sessions WHERE expires_at<=now();
  DELETE FROM cimd_cache WHERE expires_at<=now();
  DELETE FROM rate_limits WHERE window_start<now()-interval '2 minutes';
 `)
	return err
}
