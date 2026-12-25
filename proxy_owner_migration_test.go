package main

import (
	"time"

	. "github.com/onsi/ginkgo/v2"
	. "github.com/onsi/gomega"
)

type legacyProxyApproval struct {
	FamilyID string
	Family   tokenFamily `gorm:"foreignKey:FamilyID;constraint:proxy_approvals_family_fkey,OnDelete:CASCADE"`
}

func (legacyProxyApproval) TableName() string { return "proxy_approvals" }

type legacyProxySubscription struct {
	FamilyID string
	Family   tokenFamily `gorm:"foreignKey:FamilyID;constraint:proxy_subscriptions_family_fkey,OnDelete:CASCADE"`
}

func (legacyProxySubscription) TableName() string { return "proxy_subscriptions" }

var _ = Describe("upstream ownership migration", func() {
	It("preserves existing OAuth owner IDs and their cascading cleanup", func(ctx SpecContext) {
		db := integrationDB(ctx)
		expiry := time.Now().Add(time.Hour)
		family := tokenFamily{ID: randomValue(), Issuer: fixtureIssuer, Resource: fixtureResource, ExpiresAt: expiry}
		approval := proxyApproval{
			OwnerID: family.ID, OAuthFamilyID: &family.ID, Digest: digest("fixture-handle"), UpstreamID: []byte("fixture"),
			Issuer: fixtureIssuer, Resource: fixtureResource, ExpiresAt: expiry,
		}
		subscription := proxySubscription{
			ID: randomValue(), OwnerID: family.ID, OAuthFamilyID: &family.ID, Issuer: fixtureIssuer,
			Resource: fixtureResource, Callback: "https://receiver.example.test/callback", Secret: []byte("fixture"), ExpiresAt: expiry,
		}
		orm := db.orm.WithContext(ctx)
		Expect(orm.Create(&family).Error).To(Succeed())
		Expect(orm.Create(&approval).Error).To(Succeed())
		Expect(orm.Create(&subscription).Error).To(Succeed())

		m := orm.Migrator()
		for _, model := range []any{&proxyApproval{}, &proxySubscription{}} {
			Expect(m.DropConstraint(model, "Family")).To(Succeed())
			Expect(m.DropColumn(model, "OAuthFamilyID")).To(Succeed())
		}
		Expect(m.CreateConstraint(&legacyProxyApproval{}, "Family")).To(Succeed())
		Expect(m.CreateConstraint(&legacyProxySubscription{}, "Family")).To(Succeed())

		Expect(db.migrate(ctx)).To(Succeed())
		Expect(db.migrate(ctx)).To(Succeed())
		var migratedApproval proxyApproval
		Expect(orm.Take(&migratedApproval, proxyApproval{OwnerID: family.ID, Digest: approval.Digest}).Error).To(Succeed())
		Expect(migratedApproval.OAuthFamilyID).To(Equal(&family.ID))
		var migratedSubscription proxySubscription
		Expect(orm.Take(&migratedSubscription, proxySubscription{ID: subscription.ID}).Error).To(Succeed())
		Expect(migratedSubscription.OwnerID).To(Equal(family.ID))
		Expect(migratedSubscription.OAuthFamilyID).To(Equal(&family.ID))

		Expect(orm.Delete(&family).Error).To(Succeed())
		Expect(orm.Take(&proxyApproval{Digest: approval.Digest}).Error).To(MatchError(errMissing))
		Expect(orm.Take(&proxySubscription{ID: subscription.ID}).Error).To(MatchError(errMissing))
	})
})
