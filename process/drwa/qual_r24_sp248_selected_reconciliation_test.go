package drwa

import (
	"fmt"
	"math/big"
	"testing"

	"github.com/stretchr/testify/require"
)

func TestQualR24SP248SelectedClaim(t *testing.T) {
	for n := 1; n <= 6; n++ {
		programme := fmt.Sprintf("synthetic-sp2-03-programme-%d", n)
		b := syntheticClaimBinding{programme: programme, obligation: "synthetic-original-obligation", token: "DEMO-abcdef", units: "synthetic-lot", beneficiary: "synthetic-beneficiary", entitlement: "synthetic-entitlement", operation: "synthetic-original-operation", version: 1, quantity: big.NewInt(4)}
		a := syntheticClaimAssessment{binding: b, payment: syntheticPaymentAssessment{method: "S1", matched: true, canonical: true, undisputed: true},
			fulfilled: big.NewInt(4), paymentEvidence: "synthetic-payment-evidence", independentlyReviewed: true, current: true}
		require.NoError(t, assessSyntheticClaim(b, a, 60001, 8))
		for _, c := range []struct {
			name   string
			change func(*syntheticClaimAssessment)
		}{
			{"wrong beneficiary", func(a *syntheticClaimAssessment) { a.binding.beneficiary = "other" }},
			{"wrong identity", func(a *syntheticClaimAssessment) { a.binding.obligation = "other" }},
			{"wrong nonce", func(a *syntheticClaimAssessment) { a.binding.nonce++ }},
			{"wrong units", func(a *syntheticClaimAssessment) { a.binding.units = "other" }},
			{"stale binding", func(a *syntheticClaimAssessment) { a.binding.version++ }},
			{"missing independent review", func(a *syntheticClaimAssessment) { a.independentlyReviewed = false }},
			{"partial", func(a *syntheticClaimAssessment) { a.fulfilled = big.NewInt(3) }},
			{"overpayment cannot replace exact fulfilment", func(a *syntheticClaimAssessment) { a.fulfilled = big.NewInt(5) }},
			{"default", func(a *syntheticClaimAssessment) { a.defaulted = true }},
			{"noncash", func(a *syntheticClaimAssessment) { a.noncash = true }},
			{"missing evidence", func(a *syntheticClaimAssessment) { a.paymentEvidence = "" }},
			{"dispute", func(a *syntheticClaimAssessment) { a.payment.undisputed = false }},
			{"provisional", func(a *syntheticClaimAssessment) { a.payment.canonical = false }},
		} {
			t.Run(c.name, func(t *testing.T) {
				wrong := a
				c.change(&wrong)
				require.ErrorIs(t, assessSyntheticClaim(b, wrong, 60001, 8), errSupplyAccounting)
			})
		}
		free := syntheticClaimFreeAssessment{programme: programme, unitSelection: programme + "-claim-free-unit-selection", evidence: programme + "-claim-free-evidence", recordsActor: programme + "-function-3", approvalActor: programme + "-function-5", current: true, recordsVerified: true, independentlyReviewed: true}
		require.NoError(t, assessSyntheticClaimFree(programme, free.unitSelection, free))
		require.ErrorIs(t, assessSyntheticClaimFree(programme, "some-other-lot", free), errSupplyAccounting)
		for _, change := range []func(*syntheticClaimFreeAssessment){
			func(a *syntheticClaimFreeAssessment) { a.recordsActor = a.approvalActor }, func(a *syntheticClaimFreeAssessment) { a.evidence = "" },
			func(a *syntheticClaimFreeAssessment) { a.recordsVerified = false }, func(a *syntheticClaimFreeAssessment) { a.independentlyReviewed = false },
			func(a *syntheticClaimFreeAssessment) { a.nativeAdmission = true },
		} {
			wrong := free
			change(&wrong)
			require.ErrorIs(t, assessSyntheticClaimFree(programme, free.unitSelection, wrong), errSupplyAccounting)
		}
	}
}

func TestQualR24SP248SelectedSettlement(t *testing.T) {
	b := syntheticSettlementBinding{programme: "synthetic-sp2-03-programme-1", order: "synthetic-order", issuerOrSeller: "synthetic-issuer", buyerOrBeneficiary: "synthetic-buyer", token: "DEMO-abcdef", asset: "synthetic-asset", network: "synthetic-network", currency: "synthetic-currency", payer: "synthetic-payer", payee: "synthetic-payee", cancellationTerms: "synthetic-terms", version: 1, expiry: 100000, asOf: 1, quantity: big.NewInt(4), amount: big.NewInt(10)}
	a := syntheticDeliveryAssessment{binding: b, payment: syntheticPaymentAssessment{method: "S2", matched: true, undisputed: true, captured: true, reconciled: true, capturedAt: 1}, currentPermissions: true, lawfulSigner: true, exactNativeAuthorization: true, reconciledBeforeContinuation: true}
	require.NoError(t, assessSyntheticDelivery(b, a, 60001, 8))
	require.ErrorIs(t, assessSyntheticDelivery(b, a, 60000, 8), errSupplyAccounting)
	require.ErrorIs(t, assessSyntheticDelivery(b, a, 0, 8), errSupplyAccounting)
	require.ErrorIs(t, assessSyntheticDelivery(b, a, 100001, 8), errSupplyAccounting)
	for _, change := range []func(*syntheticDeliveryAssessment){
		func(a *syntheticDeliveryAssessment) { a.binding.order = "other" }, func(a *syntheticDeliveryAssessment) { a.binding.amount = big.NewInt(11) },
		func(a *syntheticDeliveryAssessment) { a.binding.network = "other" }, func(a *syntheticDeliveryAssessment) { a.currentPermissions = false },
		func(a *syntheticDeliveryAssessment) { a.lawfulSigner = false }, func(a *syntheticDeliveryAssessment) { a.exactNativeAuthorization = false },
		func(a *syntheticDeliveryAssessment) { a.reconciledBeforeContinuation = false }, func(a *syntheticDeliveryAssessment) { a.priorSubmissionPossible = true },
		func(a *syntheticDeliveryAssessment) { a.unmatchedOrDuplicate = true }, func(a *syntheticDeliveryAssessment) { a.payment.method = "unknown" },
		func(a *syntheticDeliveryAssessment) { a.payment.reconciled = false }, func(a *syntheticDeliveryAssessment) { a.payment.capturedAt = 60002 },
	} {
		wrong := a
		change(&wrong)
		require.ErrorIs(t, assessSyntheticDelivery(b, wrong, 60001, 8), errSupplyAccounting)
	}
	s3 := a
	s3.payment.method = "S3"
	require.ErrorIs(t, assessSyntheticDelivery(b, s3, 60001, 8), errSupplyAccounting)
	s3.payment.receivingEvidence = true
	require.NoError(t, assessSyntheticDelivery(b, s3, 60001, 8))
	s3.payment.returned = true
	require.ErrorIs(t, assessSyntheticDelivery(b, s3, 60001, 8), errSupplyAccounting)
	refund := syntheticRefundAssessment{binding: b, destination: b.payer, asset: b.asset, currency: b.currency, originalPayerAuthenticated: true, paymentReconciled: true, deliveryRejected: true, allAuthorizationsExtinguished: true, independentApproval: true, fundingRetained: true}
	require.NoError(t, assessSyntheticRefund(b, refund, 8))
	notSubmitted := refund
	notSubmitted.deliveryRejected = false
	notSubmitted.noSubmissionProved = true
	require.NoError(t, assessSyntheticRefund(b, notSubmitted, 8))
	for _, change := range []func(*syntheticRefundAssessment){
		func(a *syntheticRefundAssessment) { a.destination = "other" }, func(a *syntheticRefundAssessment) { a.asset = "other" },
		func(a *syntheticRefundAssessment) { a.currency = "other" }, func(a *syntheticRefundAssessment) { a.originalPayerAuthenticated = false },
		func(a *syntheticRefundAssessment) { a.paymentReconciled = false }, func(a *syntheticRefundAssessment) { a.deliveryRejected = false },
		func(a *syntheticRefundAssessment) { a.allAuthorizationsExtinguished = false }, func(a *syntheticRefundAssessment) { a.independentApproval = false },
		func(a *syntheticRefundAssessment) { a.fundingRetained = false },
	} {
		wrong := refund
		change(&wrong)
		require.ErrorIs(t, assessSyntheticRefund(b, wrong, 8), errSupplyAccounting)
	}
	continuation := syntheticSettlementContinuation{binding: b, paymentEvidenceCurrent: true, canonicalBurnEvidenceCurrent: true, canonicallyBurned: true, paymentReversed: true}
	obligations, err := assessSyntheticSettlementContinuation(b, continuation, 8)
	require.NoError(t, err)
	require.Equal(t, syntheticSettlementObligations{retainFunding: true, escalateIncident: true}, obligations)
	continuation.canonicalBurnEvidenceCurrent = false
	_, err = assessSyntheticSettlementContinuation(b, continuation, 8)
	require.ErrorIs(t, err, errSupplyAccounting)
	continuation.canonicalBurnEvidenceCurrent = true
	continuation.canonicallyBurned = false
	continuation.paymentReversed = false
	continuation.terminalPaymentFailed = true
	obligations, err = assessSyntheticSettlementContinuation(b, continuation, 8)
	require.NoError(t, err)
	require.Equal(t, syntheticSettlementObligations{retainFunding: true, outstandingClaim: true}, obligations)
	continuation.terminalPaymentFailed = false
	continuation.methodFinalPaid = true
	obligations, err = assessSyntheticSettlementContinuation(b, continuation, 8)
	require.NoError(t, err)
	require.Equal(t, syntheticSettlementObligations{retainFunding: true, reconcileBurn: true, preventDuplicatePayoutOrResale: true}, obligations)
	continuation.paymentReversed = true
	_, err = assessSyntheticSettlementContinuation(b, continuation, 8)
	require.ErrorIs(t, err, errSupplyAccounting)

}

func TestQualR24SP248SelectedHoldings(t *testing.T) {
	p := "synthetic-sp2-03-programme-1"
	subject := "synthetic-investor"
	expected := syntheticHoldingsCoordinate{p, subject, 1, 2, 3, 100}
	s := syntheticHoldingsSnapshot{programme: p, subject: subject, policyVersion: 1, recordVersion: 2, supplyVersion: 3, at: 100,
		canonicalSupply: big.NewInt(400), reconciled: true, interests: []syntheticHoldingInterest{
			{"synthetic-direct", subject, big.NewInt(50)}, {"synthetic-custody", subject, big.NewInt(20)}, {"synthetic-inbound", subject, big.NewInt(10)},
		}}
	total, err := assessSyntheticHoldings(expected, s, 10, 8)
	require.NoError(t, err)
	require.Equal(t, big.NewInt(80), total)
	require.NoError(t, assessSyntheticSupplyHoldings(expected, s, big.NewInt(500), 10, 8))
	require.ErrorIs(t, assessSyntheticSupplyHoldings(expected, s, big.NewInt(399), 10, 8), errSupplyAccounting)
	require.Equal(t, big.NewInt(400), s.canonicalSupply)
	for _, change := range []func(*syntheticHoldingsSnapshot){
		func(s *syntheticHoldingsSnapshot) { s.canonicalSupply = big.NewInt(0) }, func(s *syntheticHoldingsSnapshot) { s.reconciled = false },
		func(s *syntheticHoldingsSnapshot) { s.recordVersion++ }, func(s *syntheticHoldingsSnapshot) { s.at++ },
		func(s *syntheticHoldingsSnapshot) { s.interests = append(s.interests, s.interests[0]) },
		func(s *syntheticHoldingsSnapshot) {
			s.interests = []syntheticHoldingInterest{{"synthetic-other", "", big.NewInt(1)}}
		},
		func(s *syntheticHoldingsSnapshot) {
			s.interests = []syntheticHoldingInterest{{"synthetic-other", subject, big.NewInt(0)}}
		},
		func(s *syntheticHoldingsSnapshot) {
			s.interests = []syntheticHoldingInterest{{"synthetic-other", subject, big.NewInt(101)}}
			s.canonicalSupply = big.NewInt(1000)
		},
	} {
		wrong := s
		change(&wrong)
		_, err := assessSyntheticHoldings(expected, wrong, 10, 8)
		require.ErrorIs(t, err, errSupplyAccounting)
	}
	// Anticipated issuance cannot release capacity; even with a larger proposed
	// denominator an existing excess is held before canonical reconciliation.
	excess := s
	excess.canonicalSupply = big.NewInt(399)
	total, err = assessSyntheticHoldings(expected, excess, 10, 8)
	require.ErrorIs(t, err, errSupplyAccounting)
	require.Equal(t, big.NewInt(80), total)
	require.ErrorIs(t, assessSyntheticSupplyHoldings(expected, excess, big.NewInt(500), 10, 8), errSupplyAccounting)
	overflow := s
	overflow.canonicalSupply = big.NewInt(255)
	overflow.interests = []syntheticHoldingInterest{{"a", subject, big.NewInt(150)}, {"b", subject, big.NewInt(150)}}
	_, err = assessSyntheticHoldings(expected, overflow, 10, 1)
	require.ErrorIs(t, err, errSupplyAccounting)
}

func TestQualR24SP248SelectedAllocationCorrection(t *testing.T) {
	p := "synthetic-sp2-03-programme-1"
	before := claimAttributionSnapshot{programme: p, version: 1, entries: []claimAttributionEntry{
		{original: "synthetic-obligation", subject: "synthetic-A", token: "DEMO-abcdef", quantity: big.NewInt(4), kind: attributionUnfulfilled},
	}}
	after := claimAttributionSnapshot{programme: p, version: 2, predecessor: 1, entries: append([]claimAttributionEntry(nil), before.entries...)}
	after.entries[0].subject = "synthetic-corrected"
	old := []syntheticClaimAllocation{{"synthetic-obligation", "synthetic-allocation-1", "synthetic-A", big.NewInt(4)}}
	newAlloc := []syntheticClaimAllocation{{"synthetic-obligation", "synthetic-allocation-2", "synthetic-B", big.NewInt(1)}, {"synthetic-obligation", "synthetic-allocation-3", "synthetic-C", big.NewInt(3)}}
	require.NoError(t, validateSyntheticAllocationCorrection(before, after, old, newAlloc, 10, 8))
	duplicateOriginal := before
	duplicateOriginal.entries = append(append([]claimAttributionEntry(nil), before.entries...), before.entries[0])
	require.ErrorIs(t, validateSyntheticClaimAllocations(duplicateOriginal, old, 10, 8), errSupplyAccounting)

	require.Equal(t, big.NewInt(4), before.entries[0].quantity)
	require.Equal(t, big.NewInt(3), newAlloc[1].quantity)
	require.ErrorIs(t, validateSyntheticAllocationCorrection(before, after, old, newAlloc[:1], 10, 8), errSupplyAccounting)
	require.ErrorIs(t, validateSyntheticAllocationCorrection(before, after, nil, newAlloc, 10, 8), errSupplyAccounting)
	require.ErrorIs(t, validateSyntheticAllocationCorrection(after, before, old, newAlloc, 10, 8), errSupplyAccounting)
	for _, change := range []func([]syntheticClaimAllocation){
		func(a []syntheticClaimAllocation) { a[1].identity = a[0].identity }, func(a []syntheticClaimAllocation) { a[1].original = "unknown" },
		func(a []syntheticClaimAllocation) { a[1].beneficiary = "" }, func(a []syntheticClaimAllocation) { a[1].quantity = big.NewInt(4) },
	} {
		wrong := append([]syntheticClaimAllocation(nil), newAlloc...)
		change(wrong)
		require.ErrorIs(t, validateSyntheticAllocationCorrection(before, after, old, wrong, 10, 8), errSupplyAccounting)
	}
}

func TestQualR24SP248SelectedClaimSet(t *testing.T) {
	b := syntheticClaimBinding{programme: "synthetic-sp2-03-programme-1", obligation: "synthetic-original", token: "DEMO-abcdef", units: "synthetic-lot", beneficiary: "synthetic-beneficiary-A", entitlement: "synthetic-entitlement", operation: "synthetic-operation", version: 1, quantity: big.NewInt(4)}
	c := b
	c.beneficiary = "synthetic-beneficiary-B"
	c.quantity = big.NewInt(2)
	a := syntheticClaimAssessment{binding: b, payment: syntheticPaymentAssessment{method: "S1", matched: true, canonical: true, undisputed: true}, fulfilled: big.NewInt(4), paymentEvidence: "synthetic-A", independentlyReviewed: true, current: true}
	d := a
	d.binding = c
	d.fulfilled = big.NewInt(2)
	d.paymentEvidence = "synthetic-B"
	expected := []syntheticClaimBinding{b, c}
	require.NoError(t, assessSyntheticClaimSet(expected, []syntheticClaimAssessment{d, a}, 1, 10, 8))
	crossNonce := c
	crossNonce.nonce++
	crossObserved := d
	crossObserved.binding = crossNonce
	require.ErrorIs(t, assessSyntheticClaimSet([]syntheticClaimBinding{b, crossNonce}, []syntheticClaimAssessment{a, crossObserved}, 1, 10, 8), errSupplyAccounting)

	require.ErrorIs(t, assessSyntheticClaimSet(expected, []syntheticClaimAssessment{a}, 1, 10, 8), errSupplyAccounting)
	require.ErrorIs(t, assessSyntheticClaimSet([]syntheticClaimBinding{b, b}, []syntheticClaimAssessment{a, a}, 1, 10, 8), errSupplyAccounting)
	require.ErrorIs(t, assessSyntheticClaimSet(expected, []syntheticClaimAssessment{a, a}, 1, 10, 8), errSupplyAccounting)
	d.fulfilled = big.NewInt(1)
	require.ErrorIs(t, assessSyntheticClaimSet(expected, []syntheticClaimAssessment{a, d}, 1, 10, 8), errSupplyAccounting)
}

func TestQualR24SP248SelectedResaleAge(t *testing.T) {
	require.NoError(t, assessSyntheticResaleAge(60001, 1))
	require.ErrorIs(t, assessSyntheticResaleAge(60000, 1), errSupplyAccounting)
	require.ErrorIs(t, assessSyntheticResaleAge(1, 2), errSupplyAccounting)
}
