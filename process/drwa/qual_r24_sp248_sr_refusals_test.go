package drwa

import (
	"math/big"
	"testing"

	"github.com/stretchr/testify/require"
)

func qualSRClaim() syntheticClaimBinding {
	return syntheticClaimBinding{programme: "synthetic-sp2-03-programme-1", obligation: "synthetic-original", token: "DEMO-abcdef",
		units: "synthetic-units", beneficiary: "synthetic-beneficiary", entitlement: "synthetic-entitlement",
		operation: "synthetic-operation", version: 1, quantity: big.NewInt(4)}
}

func qualSRClaimAssessment(b syntheticClaimBinding) syntheticClaimAssessment {
	return syntheticClaimAssessment{binding: b, fulfilled: new(big.Int).Set(b.quantity), paymentEvidence: "synthetic-payment",
		current: true, independentlyReviewed: true, payment: syntheticPaymentAssessment{method: "S1", matched: true, undisputed: true, canonical: true}}
}

func TestQualR24SP248SRClaimRefusals(t *testing.T) {
	for _, c := range []struct {
		id     string
		change func(*syntheticClaimBinding)
	}{
		{"SR01", func(b *syntheticClaimBinding) { b.programme = "unknown" }},
		{"SR02", func(b *syntheticClaimBinding) { b.token = "invalid" }},
		{"SR03", func(b *syntheticClaimBinding) { b.obligation = "" }},
		{"SR04", func(b *syntheticClaimBinding) { b.units = "" }},
		{"SR05", func(b *syntheticClaimBinding) { b.beneficiary = "" }},
		{"SR06", func(b *syntheticClaimBinding) { b.entitlement = "" }},
		{"SR07", func(b *syntheticClaimBinding) { b.operation = "" }},
		{"SR08", func(b *syntheticClaimBinding) { b.version = 0 }},
		{"SR09", func(b *syntheticClaimBinding) { b.quantity = big.NewInt(256) }},
		{"SR10", func(b *syntheticClaimBinding) { b.quantity = big.NewInt(0) }},
	} {
		t.Run(c.id, func(t *testing.T) {
			b := qualSRClaim()
			c.change(&b)
			require.False(t, b.valid(1), "invalid detached obligation")
		})
	}
	t.Run("SR11_SR12_missing_quantities", func(t *testing.T) {
		for _, id := range []string{"SR11", "SR12"} {
			t.Run(id, func(t *testing.T) {
				expected, assessment := qualSRClaim(), qualSRClaimAssessment(qualSRClaim())
				beforeExpected, beforeAssessment := qualSRClaim(), qualSRClaimAssessment(qualSRClaim())
				require.NoError(t, assessSyntheticClaim(expected, assessment, 70000, 1))
				if id == "SR11" {
					assessment.binding.quantity, beforeAssessment.binding.quantity = nil, nil
				} else {
					expected.quantity, beforeExpected.quantity = nil, nil
				}
				var err error
				require.NotPanics(t, func() { err = assessSyntheticClaim(expected, assessment, 70000, 1) })
				require.ErrorIs(t, err, errSupplyAccounting)
				var matches bool
				require.NotPanics(t, func() { matches = assessment.binding.matches(expected, 1) })
				require.False(t, matches)
				require.Equal(t, beforeExpected, expected)
				require.Equal(t, beforeAssessment, assessment)
			})
		}
	})
	for _, c := range []struct {
		id     string
		change func(*syntheticClaimBinding)
	}{
		{"SR13", func(b *syntheticClaimBinding) { b.programme = "synthetic-sp2-03-programme-2" }},
		{"SR15", func(b *syntheticClaimBinding) { b.token = "OTHER-abcdef" }},
		{"SR19", func(b *syntheticClaimBinding) { b.entitlement = "different-entitlement" }},
		{"SR20", func(b *syntheticClaimBinding) { b.operation = "different-operation" }},
		{"SR22", func(b *syntheticClaimBinding) { b.quantity = big.NewInt(5) }},
	} {
		t.Run(c.id, func(t *testing.T) {
			b, other := qualSRClaim(), qualSRClaim()
			c.change(&other)
			require.True(t, other.valid(1), "individually valid is not the same obligation")
			require.False(t, other.matches(b, 1))
			require.ErrorIs(t, assessSyntheticClaim(b, qualSRClaimAssessment(other), 70000, 1), errSupplyAccounting)
		})
	}
	b := qualSRClaim()
	a := qualSRClaimAssessment(b)
	a.current = false
	require.ErrorIs(t, assessSyntheticClaim(b, a, 70000, 1), errSupplyAccounting, "SR37")
	t.Run("SR44", func(t *testing.T) {
		expected, assessment := qualSRClaim(), qualSRClaimAssessment(qualSRClaim())
		beforeExpected, beforeAssessment := qualSRClaim(), qualSRClaimAssessment(qualSRClaim())
		require.NoError(t, assessSyntheticClaim(expected, assessment, 70000, 1))
		assessment.fulfilled, beforeAssessment.fulfilled = nil, nil
		var err error
		require.NotPanics(t, func() { err = assessSyntheticClaim(expected, assessment, 70000, 1) })
		require.ErrorIs(t, err, errSupplyAccounting)
		require.Equal(t, beforeExpected, expected)
		require.Equal(t, beforeAssessment, assessment)
	})
}

func TestQualR24SP248SRPaymentRefusals(t *testing.T) {
	for _, c := range []struct {
		id         string
		assessment syntheticPaymentAssessment
	}{
		{"SR23", syntheticPaymentAssessment{method: "S1", undisputed: true, canonical: true}},
		{"SR27", syntheticPaymentAssessment{method: "S2", matched: true, undisputed: true, reconciled: true, capturedAt: 1}},
		{"SR34", syntheticPaymentAssessment{method: "S3", matched: true, undisputed: true, receivingEvidence: true}},
	} {
		t.Run(c.id, func(t *testing.T) {
			require.False(t, c.assessment.final(70000))
			b := qualSRClaim()
			a := qualSRClaimAssessment(b)
			a.payment = c.assessment
			require.ErrorIs(t, assessSyntheticClaim(b, a, 70000, 1), errSupplyAccounting)
		})
	}
}

func qualSRClaimFree(p string) syntheticClaimFreeAssessment {
	return syntheticClaimFreeAssessment{programme: p, unitSelection: p + "-claim-free-unit-selection", evidence: p + "-claim-free-evidence",
		recordsActor: p + "-function-3", approvalActor: p + "-function-5", current: true, recordsVerified: true, independentlyReviewed: true}
}
func TestQualR24SP248SRClaimFreeRefusals(t *testing.T) {
	p := "synthetic-sp2-03-programme-1"
	a := qualSRClaimFree("unknown-programme")
	require.ErrorIs(t, assessSyntheticClaimFree(a.programme, a.unitSelection, a), errSupplyAccounting, "SR47")
	for _, c := range []struct {
		id     string
		change func(*syntheticClaimFreeAssessment, *string)
	}{
		{"SR48", func(a *syntheticClaimFreeAssessment, _ *string) { a.programme = "synthetic-sp2-03-programme-2" }},
		{"SR49", func(a *syntheticClaimFreeAssessment, u *string) { *u = "other-lot"; a.unitSelection = *u }},
		{"SR50", func(a *syntheticClaimFreeAssessment, _ *string) { a.unitSelection = "other-lot" }},
		{"SR53", func(a *syntheticClaimFreeAssessment, _ *string) { a.approvalActor = "" }},
		{"SR54", func(a *syntheticClaimFreeAssessment, _ *string) { a.current = false }},
	} {
		t.Run(c.id, func(t *testing.T) {
			a := qualSRClaimFree(p)
			u := a.unitSelection
			c.change(&a, &u)
			require.ErrorIs(t, assessSyntheticClaimFree(p, u, a), errSupplyAccounting)
		})
	}
}

func qualSRSettlement() syntheticSettlementBinding {
	return syntheticSettlementBinding{programme: "synthetic-sp2-03-programme-1", order: "synthetic-order", issuerOrSeller: "synthetic-issuer", buyerOrBeneficiary: "synthetic-buyer",
		token: "DEMO-abcdef", asset: "synthetic-asset", network: "synthetic-network", currency: "synthetic-currency", payer: "synthetic-payer", payee: "synthetic-payee",
		cancellationTerms: "synthetic-terms", version: 1, asOf: 100, expiry: 1000, quantity: big.NewInt(4), amount: big.NewInt(10)}
}

func TestQualR24SP248SRSettlementBindingRefusals(t *testing.T) {
	for _, c := range []struct {
		id     string
		change func(*syntheticSettlementBinding)
	}{
		{"SR58", func(b *syntheticSettlementBinding) { b.programme = "unknown" }},
		{"SR59", func(b *syntheticSettlementBinding) { b.token = "invalid" }},
		{"SR60", func(b *syntheticSettlementBinding) { b.order = "" }},
		{"SR61", func(b *syntheticSettlementBinding) { b.issuerOrSeller = "" }},
		{"SR62", func(b *syntheticSettlementBinding) { b.buyerOrBeneficiary = "" }},
		{"SR63", func(b *syntheticSettlementBinding) { b.asset = "" }},
		{"SR64", func(b *syntheticSettlementBinding) { b.network = "" }},
		{"SR65", func(b *syntheticSettlementBinding) { b.currency = "" }},
		{"SR66", func(b *syntheticSettlementBinding) { b.payer = "" }},
		{"SR67", func(b *syntheticSettlementBinding) { b.payee = "" }},
		{"SR68", func(b *syntheticSettlementBinding) { b.cancellationTerms = "" }},
		{"SR69", func(b *syntheticSettlementBinding) { b.version = 0 }},
		{"SR70", func(b *syntheticSettlementBinding) { b.asOf = b.expiry + 1 }},
		{"SR72", func(b *syntheticSettlementBinding) { b.quantity = big.NewInt(256) }},
		{"SR73", func(b *syntheticSettlementBinding) { b.quantity = big.NewInt(0) }},
		{"SR74", func(b *syntheticSettlementBinding) { b.amount = big.NewInt(256) }},
		{"SR75", func(b *syntheticSettlementBinding) { b.amount = big.NewInt(0) }},
	} {
		t.Run(c.id, func(t *testing.T) { b := qualSRSettlement(); c.change(&b); require.False(t, b.valid(1)) })
	}
	t.Run("SR71_inclusive_expiry", func(t *testing.T) {
		b := qualSRSettlement()
		b.asOf = b.expiry
		require.True(t, b.valid(1))
	})
	t.Run("SR76_SR77_missing_amount", func(t *testing.T) {
		makeAssessment := func() syntheticDeliveryAssessment {
			return syntheticDeliveryAssessment{binding: qualSRSettlement(),
				payment:            syntheticPaymentAssessment{method: "S1", matched: true, canonical: true, undisputed: true},
				currentPermissions: true, lawfulSigner: true, exactNativeAuthorization: true, reconciledBeforeContinuation: true}
		}
		for _, id := range []string{"SR76", "SR77"} {
			t.Run(id, func(t *testing.T) {
				expected, assessment := qualSRSettlement(), makeAssessment()
				beforeExpected, beforeAssessment := qualSRSettlement(), makeAssessment()
				require.NoError(t, assessSyntheticDelivery(expected, assessment, expected.asOf, 1))
				if id == "SR76" {
					assessment.binding.amount, beforeAssessment.binding.amount = nil, nil
				} else {
					expected.amount, beforeExpected.amount = nil, nil
				}
				var err error
				require.NotPanics(t, func() { err = assessSyntheticDelivery(expected, assessment, expected.asOf, 1) })
				require.ErrorIs(t, err, errSupplyAccounting)
				var matches bool
				require.NotPanics(t, func() { matches = assessment.binding.matches(expected, 1) })
				require.False(t, matches)
				require.Equal(t, beforeExpected, expected)
				require.Equal(t, beforeAssessment, assessment)
			})
		}
	})
	t.Run("SR78_quantity", func(t *testing.T) {
		b, different := qualSRSettlement(), qualSRSettlement()
		different.quantity = big.NewInt(5)
		require.False(t, different.matches(b, 1))
	})
	t.Run("SR80_independent_allocations_equal_values", func(t *testing.T) {
		b, copy := qualSRSettlement(), qualSRSettlement()
		require.NotSame(t, b.amount, copy.amount)
		require.NotSame(t, b.quantity, copy.quantity)
		require.True(t, b.matches(copy, 1))
	})
}

func TestQualR24SP248SRDeliveryRefundRefusals(t *testing.T) {
	b := qualSRSettlement()
	a := syntheticDeliveryAssessment{binding: b, payment: syntheticPaymentAssessment{method: "S1", matched: true, canonical: true, undisputed: true}, currentPermissions: true, lawfulSigner: true, exactNativeAuthorization: true, reconciledBeforeContinuation: true}
	require.ErrorIs(t, assessSyntheticDelivery(b, a, b.asOf-1, 1), errSupplyAccounting, "SR83")
	require.NoError(t, assessSyntheticDelivery(b, a, b.asOf, 1), "SR84")
	require.NoError(t, assessSyntheticDelivery(b, a, b.expiry, 1), "SR86")
	require.ErrorIs(t, assessSyntheticDelivery(b, a, b.expiry+1, 1), errSupplyAccounting)
	r := syntheticRefundAssessment{binding: b, destination: b.payer, asset: b.asset, currency: b.currency, originalPayerAuthenticated: true, paymentReconciled: true, deliveryRejected: true, allAuthorizationsExtinguished: true, independentApproval: true, fundingRetained: true}
	r.binding.order = "another-order"
	require.ErrorIs(t, assessSyntheticRefund(b, r, 1), errSupplyAccounting, "SR94")
}

func TestQualR24SP248SRClaimSetRefusals(t *testing.T) {
	b, c := qualSRClaim(), qualSRClaim()
	c.obligation = "another-original"
	a, d := qualSRClaimAssessment(b), qualSRClaimAssessment(c)
	require.ErrorIs(t, assessSyntheticClaimSet(nil, nil, 1, 2, 1), errSupplyAccounting, "SR106")
	require.ErrorIs(t, assessSyntheticClaimSet([]syntheticClaimBinding{b, c}, []syntheticClaimAssessment{a, d}, 1, 1, 1), errSupplyAccounting, "SR108")
	require.NoError(t, assessSyntheticClaimSet([]syntheticClaimBinding{b, c}, []syntheticClaimAssessment{a, d}, 1, 2, 1), "SR109")
	for _, p := range []struct {
		id     string
		change func(*syntheticClaimBinding)
	}{
		{"SR112", func(b *syntheticClaimBinding) { b.programme = "synthetic-sp2-03-programme-2" }},
		{"SR113", func(b *syntheticClaimBinding) { b.token = "OTHER-abcdef" }},
	} {
		t.Run(p.id, func(t *testing.T) {
			other := c
			p.change(&other)
			require.ErrorIs(t, assessSyntheticClaimSet([]syntheticClaimBinding{b, other}, []syntheticClaimAssessment{a, qualSRClaimAssessment(other)}, 1, 2, 1), errSupplyAccounting)
		})
	}
}

func TestQualR24SP248SRContinuationRefusals(t *testing.T) {
	b := qualSRSettlement()
	base := syntheticSettlementContinuation{binding: b, paymentEvidenceCurrent: true, canonicalBurnEvidenceCurrent: true}
	for _, c := range []struct {
		id     string
		change func(*syntheticSettlementContinuation)
	}{
		{"SR119", func(a *syntheticSettlementContinuation) {
			a.binding.order = "other"
			a.canonicallyBurned = true
			a.paymentReversed = true
		}},
		{"SR120", func(a *syntheticSettlementContinuation) {
			a.paymentEvidenceCurrent = false
			a.canonicallyBurned = true
			a.paymentReversed = true
		}},
		{"SR122", func(a *syntheticSettlementContinuation) { a.canonicallyBurned = true }},
		{"SR124", func(a *syntheticSettlementContinuation) { a.canonicallyBurned = true; a.terminalPaymentFailed = true }},
		{"SR125", func(a *syntheticSettlementContinuation) {}},
		{"SR126", func(a *syntheticSettlementContinuation) { a.terminalPaymentFailed = true; a.methodFinalPaid = true }},
		{"SR127", func(a *syntheticSettlementContinuation) { a.canonicallyBurned = true; a.methodFinalPaid = true }},
		{"SR128", func(a *syntheticSettlementContinuation) {}},
		{"SR130", func(a *syntheticSettlementContinuation) { a.terminalPaymentFailed = true; a.methodFinalPaid = true }},
	} {
		t.Run(c.id, func(t *testing.T) {
			a := base
			c.change(&a)
			got, err := assessSyntheticSettlementContinuation(b, a, 1)
			require.ErrorIs(t, err, errSupplyAccounting)
			require.Equal(t, syntheticSettlementObligations{}, got)
		})
	}
}
