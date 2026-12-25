package main

import (
	"time"

	"github.com/lib/pq"
)

type schemaLock struct {
	ID int16 `gorm:"primaryKey;autoIncrement:false"`
}

func (schemaLock) TableName() string { return "sidecar_schema_lock" }

type storageMode struct {
	ID     int16 `gorm:"primaryKey;autoIncrement:false"`
	Shared bool  `gorm:"not null"`
}

func (storageMode) TableName() string { return "sidecar_storage_mode" }

type oauthClient struct {
	ID         string         `gorm:"primaryKey"`
	Name       string         `gorm:"not null"`
	Redirects  pq.StringArray `gorm:"type:text[];not null"`
	AuthMethod string         `gorm:"not null"`
	SecretHash string         `gorm:"not null"`
	Refresh    bool           `gorm:"not null"`
}

type cimdCacheEntry struct {
	ID        string    `gorm:"primaryKey"`
	Document  []byte    `gorm:"not null"`
	ExpiresAt time.Time `gorm:"not null;index:cimd_cache_expiry"`
}

func (cimdCacheEntry) TableName() string { return "cimd_cache" }

type browserSessionRow struct {
	ID            string    `gorm:"primaryKey"`
	BrowserHash   string    `gorm:"not null"`
	Issuer        string    `gorm:"not null"`
	Resource      string    `gorm:"not null"`
	ClientID      string    `gorm:"not null"`
	ClientName    string    `gorm:"not null"`
	RedirectURI   string    `gorm:"not null"`
	ClientState   string    `gorm:"not null"`
	Challenge     string    `gorm:"not null"`
	Refresh       bool      `gorm:"not null"`
	OIDCStateHash string    `gorm:"column:oidc_state_hash;not null"`
	ExpiresAt     time.Time `gorm:"not null;index:browser_sessions_expiry"`
}

func (browserSessionRow) TableName() string { return "browser_sessions" }

type authorizationCode struct {
	CodeHash    string    `gorm:"primaryKey"`
	ClientID    string    `gorm:"not null"`
	Issuer      string    `gorm:"not null"`
	Resource    string    `gorm:"not null"`
	RedirectURI string    `gorm:"not null"`
	Challenge   string    `gorm:"not null"`
	Subject     string    `gorm:"not null"`
	Refresh     bool      `gorm:"not null"`
	FamilyID    string    `gorm:"column:family;not null"`
	ExpiresAt   time.Time `gorm:"not null;index:authorization_codes_expiry"`
}

type tokenFamily struct {
	ID           string    `gorm:"primaryKey"`
	ClientID     string    `gorm:"not null"`
	Issuer       string    `gorm:"not null"`
	Resource     string    `gorm:"not null"`
	Subject      string    `gorm:"not null"`
	Revoked      bool      `gorm:"not null"`
	ExpiresAt    time.Time `gorm:"not null;index:token_families_expiry"`
	MaxExpiresAt *time.Time
}

type accessToken struct {
	TokenHash string      `gorm:"primaryKey"`
	FamilyID  string      `gorm:"column:family;not null;index:access_tokens_family"`
	Family    tokenFamily `gorm:"foreignKey:FamilyID;constraint:access_tokens_family_fkey,OnDelete:CASCADE"`
	ExpiresAt time.Time   `gorm:"not null;index:access_tokens_expiry"`
}

type refreshToken struct {
	TokenHash string      `gorm:"primaryKey"`
	FamilyID  string      `gorm:"column:family;not null;index:refresh_tokens_family"`
	Family    tokenFamily `gorm:"foreignKey:FamilyID;constraint:refresh_tokens_family_fkey,OnDelete:CASCADE"`
	Used      bool        `gorm:"not null"`
}

type rateLimit struct {
	Bucket      string    `gorm:"primaryKey"`
	WindowStart time.Time `gorm:"not null;index:rate_limits_expiry"`
	Attempts    int32     `gorm:"not null"`
}

// Gateway subscriptions retain ownership and use an optional OAuth family for cascading cleanup.
type proxySubscription struct {
	ID            string      `gorm:"primaryKey"`
	OwnerID       string      `gorm:"column:family_id;not null;index:idx_proxy_subscriptions_family_id"`
	OAuthFamilyID *string     `gorm:"column:oauth_family_id;index"`
	Family        tokenFamily `gorm:"foreignKey:OAuthFamilyID;constraint:proxy_subscriptions_oauth_family_fkey,OnDelete:CASCADE"`
	Issuer        string      `gorm:"not null"`
	Resource      string      `gorm:"not null"`
	Callback      string      `gorm:"not null"`
	Secret        []byte      `gorm:"not null"`
	Generation    string      `gorm:"not null"`
	ExpiresAt     time.Time   `gorm:"not null;index"`
	Ready         bool        `gorm:"not null"`
}

type proxyReceipt struct {
	SubscriptionID string            `gorm:"primaryKey"`
	ID             string            `gorm:"primaryKey"`
	Subscription   proxySubscription `gorm:"foreignKey:SubscriptionID;constraint:proxy_receipts_subscription_fkey,OnDelete:CASCADE"`
}

type proxyApproval struct {
	OwnerID       string      `gorm:"column:family_id;primaryKey"`
	OAuthFamilyID *string     `gorm:"column:oauth_family_id;index"`
	Family        tokenFamily `gorm:"foreignKey:OAuthFamilyID;constraint:proxy_approvals_oauth_family_fkey,OnDelete:CASCADE"`
	Digest        string      `gorm:"primaryKey"`
	UpstreamID    []byte      `gorm:"not null"`
	Issuer        string      `gorm:"not null"`
	Resource      string      `gorm:"not null"`
	ExpiresAt     time.Time   `gorm:"not null;index"`
}

// Keep referenced tables before their dependents.
var initialModels = []any{
	&oauthClient{}, &cimdCacheEntry{}, &browserSessionRow{}, &authorizationCode{},
	&tokenFamily{}, &accessToken{}, &refreshToken{}, &rateLimit{},
	&proxySubscription{}, &proxyReceipt{}, &proxyApproval{},
}
