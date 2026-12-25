package main

import (
	"context"
	"database/sql"
	"errors"
	"math"
	"net/url"
	"time"

	"gorm.io/driver/postgres"
	"gorm.io/gorm"
	"gorm.io/gorm/clause"
	"gorm.io/gorm/logger"
)

var (
	errGrant   = errors.New("invalid grant")
	errMissing = gorm.ErrRecordNotFound
	writeLock  = clause.Locking{Strength: "UPDATE"}
)

type store struct {
	orm                         *gorm.DB
	pool                        *sql.DB
	issuer, resource, namespace string
}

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
	return openConfiguredStore(ctx, config{database: dsn})
}

func openConfiguredStore(ctx context.Context, cfg config) (*store, error) {
	dsn := cfg.database
	u, err := url.Parse(dsn)
	if err != nil || (u.Scheme != "postgres" && u.Scheme != "postgresql") {
		return nil, errors.New("DATABASE_URL must be a PostgreSQL URL")
	}
	q, err := url.ParseQuery(u.RawQuery)
	if err != nil || len(q["sslmode"]) != 1 {
		return nil, errors.New("DATABASE_URL requires an explicit sslmode")
	}
	switch q.Get("sslmode") {
	case "disable", "require", "verify-ca", "verify-full":
	default:
		return nil, errors.New("DATABASE_URL requires an explicit sslmode")
	}
	q.Set("connect_timeout", "5")
	u.RawQuery = q.Encode()

	orm, err := gorm.Open(postgres.Open(u.String()), &gorm.Config{
		Logger: logger.Discard, DisableAutomaticPing: true, SkipDefaultTransaction: true,
	})
	if err != nil {
		return nil, errors.New("invalid DATABASE_URL")
	}
	pool, err := orm.DB()
	if err != nil {
		return nil, err
	}
	pool.SetMaxOpenConns(12)
	pool.SetMaxIdleConns(4)
	pool.SetConnMaxIdleTime(5 * time.Minute)
	db := &store{orm: orm, pool: pool}
	if cfg.sharedDatabase {
		db.issuer, db.resource = cfg.issuer, cfg.resource
		db.namespace = digest(cfg.issuer+"\x00"+cfg.resource) + ":"
	}
	if err := db.migrate(ctx); err != nil {
		_ = pool.Close()
		return nil, err
	}
	return db, nil
}

func (db *store) migrate(ctx context.Context) error {
	migrator := db.orm.WithContext(ctx).Migrator()
	lock := schemaLock{ID: 1}
	if !migrator.HasTable(&lock) {
		// Another process may win creation of the lock table during first boot.
		if err := migrator.CreateTable(&lock); err != nil && !migrator.HasTable(&lock) {
			return err
		}
	}
	return db.transaction(ctx, func(tx *gorm.DB) error {
		if err := tx.Clauses(clause.OnConflict{DoNothing: true}).Create(&lock).Error; err != nil {
			return err
		}
		if err := tx.Clauses(writeLock).Take(&lock).Error; err != nil {
			return err
		}

		// Preserve the schema and defaults of databases created by earlier binaries.
		// The ORM writes all required values on both existing and fresh databases.
		migrator := tx.Migrator()
		if !migrator.HasTable(&storageMode{}) {
			if db.namespace != "" && migrator.HasTable(&oauthClient{}) {
				return errors.New("shared mode requires a new sidecar database")
			}
			if err := migrator.CreateTable(&storageMode{}); err != nil {
				return err
			}
			if err := tx.Create(&storageMode{ID: 1, Shared: db.namespace != ""}).Error; err != nil {
				return err
			}
		}
		mode := storageMode{ID: 1}
		if err := tx.Take(&mode).Error; err != nil {
			return err
		}
		if mode.Shared != (db.namespace != "") {
			return errors.New("database mode does not match DATABASE_SHARED")
		}
		for _, model := range initialModels {
			if !migrator.HasTable(model) {
				if err := migrator.CreateTable(model); err != nil {
					return err
				}
			}
		}
		if !migrator.HasColumn(&tokenFamily{}, "MaxExpiresAt") {
			if err := migrator.AddColumn(&tokenFamily{}, "MaxExpiresAt"); err != nil {
				return err
			}
		}
		return migrateProxyOwners(tx)
	})
}

// Earlier gateway tables tied the owner column directly to an OAuth family.
// Preserve existing owner IDs and move the optional relationship to its own
// column before permitting static owners.
func migrateProxyOwners(tx *gorm.DB) error {
	migrator := tx.Migrator()
	for _, table := range []struct {
		model         any
		oldConstraint string
	}{
		{&proxySubscription{}, "proxy_subscriptions_family_fkey"},
		{&proxyApproval{}, "proxy_approvals_family_fkey"},
	} {
		if !migrator.HasConstraint(table.model, table.oldConstraint) {
			continue
		}
		if err := migrator.AddColumn(table.model, "OAuthFamilyID"); err != nil {
			return err
		}
		if err := tx.Model(table.model).Where(clause.Neq{Column: "family_id", Value: ""}).
			UpdateColumn("oauth_family_id", clause.Column{Name: "family_id"}).Error; err != nil {
			return err
		}
		if err := migrator.CreateIndex(table.model, "OAuthFamilyID"); err != nil {
			return err
		}
		if err := migrator.CreateConstraint(table.model, "Family"); err != nil {
			return err
		}
		if err := migrator.DropConstraint(table.model, table.oldConstraint); err != nil {
			return err
		}
	}
	return nil
}

func (db *store) transaction(ctx context.Context, f func(*gorm.DB) error) error {
	return db.orm.WithContext(ctx).Transaction(f, &sql.TxOptions{Isolation: sql.LevelReadCommitted})
}

func (db *store) close() { _ = db.pool.Close() }

func (db *store) ready(ctx context.Context) error { return db.pool.PingContext(ctx) }

func unexpired(at time.Time) clause.Gt { return clause.Gt{Column: "expires_at", Value: at} }

func (db *store) putClient(ctx context.Context, c client) error {
	return db.orm.WithContext(ctx).Create(&oauthClient{
		ID: db.namespace + c.id, Name: c.name, Redirects: c.redirects, AuthMethod: c.method, SecretHash: c.secretHash, Refresh: c.refresh,
	}).Error
}

func (db *store) client(ctx context.Context, id string) (client, error) {
	row := oauthClient{ID: db.namespace + id}
	err := db.orm.WithContext(ctx).Take(&row).Error
	return client{id: id, name: row.Name, redirects: row.Redirects, method: row.AuthMethod,
		secretHash: row.SecretHash, refresh: row.Refresh}, err
}

func (db *store) cachedDocument(ctx context.Context, key string) ([]byte, error) {
	row := cimdCacheEntry{ID: db.namespace + key}
	err := db.orm.WithContext(ctx).Where(unexpired(time.Now())).Take(&row).Error
	return row.Document, err
}

func (db *store) cacheDocument(ctx context.Context, key string, body []byte, seconds int) error {
	return db.orm.WithContext(ctx).Clauses(clause.OnConflict{
		Columns: []clause.Column{{Name: "id"}}, DoUpdates: clause.AssignmentColumns([]string{"document", "expires_at"}),
	}).Create(&cimdCacheEntry{ID: db.namespace + key, Document: body, ExpiresAt: time.Now().Add(time.Duration(seconds) * time.Second)}).Error
}

func (db *store) startSession(ctx context.Context, s browserSession) error {
	return db.orm.WithContext(ctx).Create(&browserSessionRow{
		ID: digest(s.id), BrowserHash: digest(s.browser), Issuer: s.issuer, Resource: s.resource, ClientID: s.client,
		ClientName: s.name, RedirectURI: s.redirect, ClientState: s.state, Challenge: s.challenge, Refresh: s.refresh,
		ExpiresAt: time.Now().Add(10 * time.Minute),
	}).Error
}

func activeSession(tx *gorm.DB, s browserSession, now time.Time) *gorm.DB {
	return tx.Where(map[string]any{"id": digest(s.id), "browser_hash": digest(s.browser),
		"issuer": s.issuer, "resource": s.resource}).Where(unexpired(now))
}

func (db *store) session(ctx context.Context, s browserSession) (browserSession, error) {
	var row browserSessionRow
	err := activeSession(db.orm.WithContext(ctx), s, time.Now()).Take(&row).Error
	s.client, s.name, s.redirect, s.state = row.ClientID, row.ClientName, row.RedirectURI, row.ClientState
	s.challenge, s.oidcState, s.refresh = row.Challenge, row.OIDCStateHash, row.Refresh
	return s, err
}

func (db *store) setOIDCState(ctx context.Context, s browserSession, state string) error {
	result := activeSession(db.orm.WithContext(ctx), s, time.Now()).Model(&browserSessionRow{}).Update("oidc_state_hash", digest(state))
	if result.Error == nil && result.RowsAffected != 1 {
		return errMissing
	}
	return result.Error
}

func (db *store) finishSession(ctx context.Context, s browserSession, subject, code string) error {
	return db.transaction(ctx, func(tx *gorm.DB) error {
		now := time.Now()
		active := activeSession(tx, s, now)
		if s.oidcState != "" {
			active = active.Where(map[string]any{"oidc_state_hash": s.oidcState})
		}
		result := active.Delete(&browserSessionRow{})
		if result.Error != nil {
			return result.Error
		}
		if result.RowsAffected != 1 {
			return errMissing
		}
		if code == "" {
			return nil
		}
		return tx.Create(&authorizationCode{CodeHash: digest(code), ClientID: s.client, Issuer: s.issuer,
			Resource: s.resource, RedirectURI: s.redirect, Challenge: s.challenge, Subject: subject,
			Refresh: s.refresh, ExpiresAt: now.Add(2 * time.Minute)}).Error
	})
}

func (db *store) redeemCode(ctx context.Context, code, id, issuer, resource, redirect, proof string, policy refreshPolicy) (tokenPair, error) {
	var pair tokenPair
	var reused bool
	err := db.transaction(ctx, func(tx *gorm.DB) error {
		now := time.Now()
		grant := authorizationCode{CodeHash: digest(code)}
		query := tx.Clauses(writeLock).Where(map[string]any{"client_id": id, "issuer": issuer, "resource": resource, "challenge": proof}).
			Where(unexpired(now))
		if redirect != "" {
			query = query.Where(map[string]any{"redirect_uri": redirect})
		}
		err := query.Take(&grant).Error
		if errors.Is(err, errMissing) {
			return errGrant
		}
		if err != nil {
			return err
		}
		if grant.FamilyID != "" {
			reused = true
			return tx.Model(&tokenFamily{ID: grant.FamilyID}).Where(map[string]any{"issuer": issuer, "resource": resource, "client_id": id}).Update("revoked", true).Error
		}
		family := tokenFamily{ID: randomValue(), ClientID: id, Issuer: issuer, Resource: resource, Subject: grant.Subject,
			ExpiresAt: now.Add(15 * time.Minute)}
		if grant.Refresh {
			family.ExpiresAt = now.Add(policy.idle)
			if policy.sliding {
				maximum := now.Add(policy.maximum)
				family.MaxExpiresAt = &maximum
			}
		}
		if err := tx.Create(&family).Error; err != nil {
			return err
		}
		if err := tx.Model(&grant).Update("family", family.ID).Error; err != nil {
			return err
		}
		pair, err = issueTokens(tx, family, grant.Refresh, now)
		return err
	})
	if err == nil && reused {
		err = errGrant
	}
	return pair, err
}

func issueTokens(tx *gorm.DB, family tokenFamily, refresh bool, now time.Time) (tokenPair, error) {
	expiry := now.Add(15 * time.Minute)
	if family.ExpiresAt.Before(expiry) {
		expiry = family.ExpiresAt
	}
	pair := tokenPair{Access: randomValue(), Type: "Bearer", Scope: scope, ExpiresIn: int(math.Ceil(expiry.Sub(now).Seconds()))}
	if err := tx.Create(&accessToken{TokenHash: digest(pair.Access), FamilyID: family.ID, ExpiresAt: expiry}).Error; err != nil {
		return tokenPair{}, err
	}
	if refresh {
		pair.Refresh = randomValue()
		if err := tx.Create(&refreshToken{TokenHash: digest(pair.Refresh), FamilyID: family.ID}).Error; err != nil {
			return tokenPair{}, err
		}
	}
	return pair, nil
}

func (db *store) rotate(ctx context.Context, token, id, issuer, resource string, policy refreshPolicy) (tokenPair, error) {
	var pair tokenPair
	var reused bool
	err := db.transaction(ctx, func(tx *gorm.DB) error {
		row := refreshToken{TokenHash: digest(token)}
		if err := tx.Take(&row).Error; err != nil {
			if errors.Is(err, errMissing) {
				return errGrant
			}
			return err
		}
		now := time.Now()
		family := tokenFamily{ID: row.FamilyID}
		err := tx.Clauses(writeLock).Where(map[string]any{"client_id": id, "issuer": issuer, "resource": resource, "revoked": false}).
			Where(unexpired(now)).Take(&family).Error
		if errors.Is(err, errMissing) {
			return errGrant
		}
		if err != nil {
			return err
		}
		now = time.Now()
		if !family.ExpiresAt.After(now) {
			return errGrant
		}

		// Read again after locking the family to see the previous rotation's result.
		if err := tx.Take(&row).Error; err != nil {
			return err
		}
		if row.Used {
			reused = true
			return tx.Model(&family).Update("revoked", true).Error
		}
		if err := tx.Model(&row).Update("used", true).Error; err != nil {
			return err
		}
		if policy.sliding && family.MaxExpiresAt != nil {
			expiry := now.Add(policy.idle)
			if expiry.After(*family.MaxExpiresAt) {
				expiry = *family.MaxExpiresAt
			}
			if expiry.After(family.ExpiresAt) {
				if err := tx.Model(&family).Update("expires_at", expiry).Error; err != nil {
					return err
				}
				family.ExpiresAt = expiry
			}
		}
		pair, err = issueTokens(tx, family, true, now)
		return err
	})
	if err == nil && reused {
		err = errGrant
	}
	return pair, err
}

func (db *store) revoke(ctx context.Context, token, id, issuer, resource string) error {
	return db.transaction(ctx, func(tx *gorm.DB) error {
		hash := digest(token)
		binding := map[string]any{"client_id": id, "issuer": issuer, "resource": resource}
		refresh := refreshToken{TokenHash: hash}
		err := tx.Take(&refresh).Error
		if err == nil {
			return tx.Model(&tokenFamily{ID: refresh.FamilyID}).Where(binding).Update("revoked", true).Error
		}
		if !errors.Is(err, errMissing) {
			return err
		}
		access := accessToken{TokenHash: hash}
		// Lock the family before deleting an access token, matching the cleanup lock order.
		familyLock := clause.Locking{Strength: "UPDATE", Table: clause.Table{Name: "Family"}}
		err = tx.Clauses(familyLock).InnerJoins("Family", tx.Where(binding)).Take(&access).Error
		if errors.Is(err, errMissing) {
			return nil
		}
		if err != nil {
			return err
		}
		if err := tx.Delete(&access).Error; err != nil {
			return err
		}
		// An access-only grant has no credential left after revocation.
		err = tx.Select("token_hash").Where(map[string]any{"family": access.FamilyID}).Take(&refreshToken{}).Error
		if errors.Is(err, errMissing) {
			return tx.Model(&tokenFamily{ID: access.FamilyID}).Update("revoked", true).Error
		}
		return err
	})
}

func (db *store) accessGrant(ctx context.Context, token, issuer, resource string) (tokenFamily, error) {
	now := time.Now()
	tx := db.orm.WithContext(ctx)
	access := accessToken{TokenHash: digest(token)}
	family := tx.Where(map[string]any{"issuer": issuer, "resource": resource, "revoked": false}).Where(
		clause.Gt{Column: clause.Column{Table: "Family", Name: "expires_at"}, Value: now},
	)
	err := tx.InnerJoins("Family", family).Where(
		clause.Gt{Column: clause.Column{Table: clause.CurrentTable, Name: "expires_at"}, Value: now},
	).Take(&access).Error
	if errors.Is(err, errMissing) {
		return tokenFamily{}, nil
	}
	return access.Family, err
}

func (db *store) activeGrant(ctx context.Context, id, issuer, resource string) (tokenFamily, error) {
	family := tokenFamily{ID: id}
	err := db.orm.WithContext(ctx).Where(map[string]any{"issuer": issuer, "resource": resource, "revoked": false}).
		Where(unexpired(time.Now())).Take(&family).Error
	if errors.Is(err, errMissing) {
		return tokenFamily{}, nil
	}
	return family, err
}

func (db *store) allow(ctx context.Context, bucket string, perMinute int) (bool, error) {
	allowed := false
	err := db.transaction(ctx, func(tx *gorm.DB) error {
		now := time.Now()
		rate := rateLimit{Bucket: db.namespace + bucket, WindowStart: now}
		// Return the current row under a write lock, including for a new bucket.
		if err := tx.Clauses(clause.OnConflict{
			Columns: []clause.Column{{Name: "bucket"}}, DoUpdates: clause.AssignmentColumns([]string{"bucket"}),
		}, clause.Returning{}).Create(&rate).Error; err != nil {
			return err
		}
		if !rate.WindowStart.After(now.Add(-time.Minute)) {
			rate.WindowStart, rate.Attempts = now, 0
		}
		if int(rate.Attempts) >= perMinute {
			return nil
		}
		allowed = true
		return tx.Model(&rate).Updates(map[string]any{"attempts": rate.Attempts + 1, "window_start": rate.WindowStart}).Error
	})
	return allowed && err == nil, err
}

func boundAccessTokens(tx *gorm.DB, binding map[string]any) *gorm.DB {
	families := tx.Model(&tokenFamily{}).Select("id").Where(binding)
	// GORM simplifies a one-value IN to equality unless the value is a slice.
	// The nested slice keeps the PostgreSQL subquery a set.
	return tx.Where(clause.IN{Column: clause.Column{Name: "family"}, Values: []any{[]any{families}}})
}

func (db *store) cleanup(ctx context.Context) error {
	return db.transaction(ctx, func(tx *gorm.DB) error {
		now := time.Now()
		expired := clause.Lte{Column: "expires_at", Value: now}
		bound := tx
		access := tx
		cache := tx
		rates := tx
		if db.namespace != "" {
			binding := map[string]any{"issuer": db.issuer, "resource": db.resource}
			bound = tx.Where(binding)
			access = boundAccessTokens(tx, binding)
			cache = tx.Where(clause.Like{Column: "id", Value: db.namespace + "%"})
			rates = tx.Where(clause.Like{Column: "bucket", Value: db.namespace + "%"})
		}
		for _, model := range []any{&tokenFamily{}, &authorizationCode{}, &browserSessionRow{}, &proxySubscription{}, &proxyApproval{}} {
			if err := bound.Session(&gorm.Session{}).Where(expired).Delete(model).Error; err != nil {
				return err
			}
		}
		if err := access.Where(expired).Delete(&accessToken{}).Error; err != nil {
			return err
		}
		if err := cache.Where(expired).Delete(&cimdCacheEntry{}).Error; err != nil {
			return err
		}
		return rates.Where(clause.Lt{Column: "window_start", Value: now.Add(-2 * time.Minute)}).Delete(&rateLimit{}).Error
	})
}
