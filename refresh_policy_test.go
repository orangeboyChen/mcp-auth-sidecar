package main

import (
	"net/http"
	"os"
	"time"

	. "github.com/onsi/ginkgo/v2"
	. "github.com/onsi/gomega"
)

var _ = Describe("refresh grant lifetime policy", func() {
	It("extends successful rotations across replicas up to the original deadline", func(ctx SpecContext) {
		db := integrationDB(ctx)
		env := envFixture()
		env["REFRESH_TOKEN_TTL"], env["REFRESH_TOKEN_SLIDING"], env["REFRESH_TOKEN_MAX_LIFETIME"] = "1h", "true", "4h"
		cfg, err := loadConfig(lookup(env))
		Expect(err).NotTo(HaveOccurred())
		entry, browser := site(newServer(cfg, db))
		replica, err := openStore(ctx, os.Getenv("TEST_DATABASE_URL"))
		Expect(err).NotTo(HaveOccurred())
		DeferCleanup(replica.close)
		second, peer := site(newServer(cfg, replica))
		id, _ := registerFixture(browser, entry.URL, "none")
		verifier := randomValue()
		code := approve(browser, entry.URL, startLogin(browser, entry.URL, authorizeFields(id, verifier))).Query().Get("code")
		pair := pairFrom(post(browser, entry.URL, "/auth/token", exchangeFields(id, verifier, code)))
		initial, err := db.accessGrant(ctx, pair.Access, cfg.issuer, cfg.resource)
		Expect(err).NotTo(HaveOccurred())
		Expect(initial.ID).NotTo(BeEmpty())
		Expect(initial.MaxExpiresAt).NotTo(BeNil())
		Expect(initial.MaxExpiresAt.Sub(initial.ExpiresAt)).To(Equal(3 * time.Hour))
		Expect(initial.ExpiresAt).To(BeTemporally("~", time.Now().Add(time.Hour), 15*time.Second))

		sooner := time.Now().Add(15 * time.Minute)
		Expect(db.orm.WithContext(ctx).Model(&initial).Update("expires_at", sooner).Error).To(Succeed())
		rotated := pairFrom(post(peer, second.URL, "/auth/token", refreshFields(id, pair.Refresh)))
		extended, err := db.accessGrant(ctx, rotated.Access, cfg.issuer, cfg.resource)
		Expect(err).NotTo(HaveOccurred())
		Expect(extended.ID).To(Equal(initial.ID))
		Expect(extended.ExpiresAt).To(BeTemporally(">", sooner))
		Expect(extended.MaxExpiresAt.Equal(*initial.MaxExpiresAt)).To(BeTrue())

		// Model a grant approaching its absolute deadline without waiting in real time.
		capTime := time.Now().UTC().Truncate(time.Microsecond).Add(5 * time.Minute)
		beforeCap := capTime.Add(-2 * time.Minute)
		Expect(db.orm.WithContext(ctx).Model(&extended).Updates(map[string]any{
			"max_expires_at": capTime, "expires_at": beforeCap,
		}).Error).To(Succeed())
		capped := pairFrom(post(peer, second.URL, "/auth/token", refreshFields(id, rotated.Refresh)))
		Expect(capped.ExpiresIn).To(BeNumerically("<=", 300))
		active, err := db.accessGrant(ctx, capped.Access, cfg.issuer, cfg.resource)
		Expect(err).NotTo(HaveOccurred())
		Expect(active.ID).To(Equal(initial.ID))
		Expect(active.ExpiresAt.Equal(capTime)).To(BeTrue())

		replay := post(browser, entry.URL, "/auth/token", refreshFields(id, rotated.Refresh))
		Expect(replay.StatusCode).To(Equal(http.StatusBadRequest))
		Expect(bodyOf(replay)).To(ContainSubstring("invalid_grant"))
		revoked := tokenFamily{ID: initial.ID}
		Expect(db.orm.WithContext(ctx).Take(&revoked).Error).To(Succeed())
		Expect(revoked.Revoked).To(BeTrue())
		Expect(revoked.ExpiresAt.Equal(capTime)).To(BeTrue())
		Expect(post(peer, second.URL, "/auth/token", refreshFields(id, capped.Refresh)).StatusCode).To(Equal(400))
	})

	It("retains existing fixed deadlines on migration or when sliding is turned on", func(ctx SpecContext) {
		db := integrationDB(ctx)
		env := envFixture()
		env["REFRESH_TOKEN_TTL"] = "2h"
		cfg, err := loadConfig(lookup(env))
		Expect(err).NotTo(HaveOccurred())
		entry, browser := site(newServer(cfg, db))
		id, _ := registerFixture(browser, entry.URL, "none")
		verifier := randomValue()
		code := approve(browser, entry.URL, startLogin(browser, entry.URL, authorizeFields(id, verifier))).Query().Get("code")
		pair := pairFrom(post(browser, entry.URL, "/auth/token", exchangeFields(id, verifier, code)))
		family, err := db.accessGrant(ctx, pair.Access, cfg.issuer, cfg.resource)
		Expect(err).NotTo(HaveOccurred())
		Expect(family.ExpiresAt).To(BeTemporally("~", time.Now().Add(2*time.Hour), 15*time.Second))
		Expect(family.MaxExpiresAt).To(BeNil())

		migrator := db.orm.WithContext(ctx).Migrator()
		Expect(migrator.DropColumn(&tokenFamily{}, "MaxExpiresAt")).To(Succeed())
		Expect(db.migrate(ctx)).To(Succeed())
		Expect(db.migrate(ctx)).To(Succeed())
		Expect(migrator.HasColumn(&tokenFamily{}, "MaxExpiresAt")).To(BeTrue())
		cfg.refresh.sliding = true
		cfg.refresh.idle = 8 * time.Hour
		sliding, peer := site(newServer(cfg, db))
		rotated := pairFrom(post(peer, sliding.URL, "/auth/token", refreshFields(id, pair.Refresh)))
		unchanged, err := db.accessGrant(ctx, rotated.Access, cfg.issuer, cfg.resource)
		Expect(err).NotTo(HaveOccurred())
		Expect(unchanged.ID).To(Equal(family.ID))
		Expect(unchanged.ExpiresAt.Equal(family.ExpiresAt)).To(BeTrue())
		Expect(unchanged.MaxExpiresAt).To(BeNil())
	})
})
