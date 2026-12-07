package drwa

import (
	"bytes"
	"math/big"
	"testing"

	"github.com/multiversx/mx-chain-core-go/core"
	"github.com/stretchr/testify/require"
)

// The deliberately detached test-supplier method assessment models only the
// SP2-06 synthetic O-05 rules. Each boolean is a competent assessment supplied
// by the test fixture, never a native check, signature, provider event, legal
// discharge or real settlement. The binding's distinct method criteria are
// inputs to the reference, not values inferred from token state.
type r50SyntheticMethodAssessment struct {
	method                        string
	matched, canonical, noDispute bool
	captured, windowClosed        bool
	receivingEvidence, reconciled bool
}

func (a r50SyntheticMethodAssessment) final() bool {
	switch a.method {
	case "S1":
		return a.matched && a.canonical && a.noDispute
	case "S2":
		return a.matched && a.captured && a.windowClosed && a.noDispute && a.reconciled
	case "S3":
		return a.matched && a.receivingEvidence && a.noDispute && a.reconciled
	default:
		return false
	}
}

// Source: SP2-06 policy_binding.json f94a2f7eff4e99d6bea1f69482c7ffa66b2b481a1ba26c9505120e5b1e0a917a.
// Supply the experimental method-assessment facts to the existing conditional
// policy evaluator. It does not establish actual fulfilment or a native burn
// approval; the producer of competent facts and exact authorization remains
// with its receiving row.
func TestQualR50SP248SyntheticMethodClaimBoundary(t *testing.T) {
	_, codec := qualRemainingCodec(t)
	body := supplyActionBody{class: supplyOrdinaryDecrease, function: core.BuiltInFunctionESDTLocalBurn,
		family: uint32(core.Fungible), token: []byte("DEMO-abcdef"), origin: bytes.Repeat([]byte{2}, 32),
		epoch: 3, cebHash: codec.hasher.Compute("synthetic CEB"), quantity: big.NewInt(4)}
	view := lifecycleReadView{token: body.token, cebHash: body.cebHash, cebEpoch: body.epoch,
		supplyOrigin: body.origin, tokenType: body.family, activation: "Active", lifecycle: "OPEN"}
	factors := ordinarySupplyFactorTable{required: supplyAllFactors}
	supplied := supplyActionPolicy{scope: []byte("test-only-programme"), digest: codec.hasher.Compute("test-only policy"),
		profileResolved: true, capability: true, nativeOriginSigned: true, normalPlane: true,
		tokenSupplyDecreaseClear: true, ownershipClear: true, ordinaryLifecycleAllowed: true,
		factors: factors, positive: supplyAllFactors, disposal: disposalApplies,
		disposalObservation: disposalObservedClear, redemptionRequirementsMet: true}
	observation := supplyProgrammeObservation{scope: supplied.scope, digest: supplied.digest, class: body.class,
		increase: supplyProgrammeRow{factors: factors, open: true}, decrease: supplyProgrammeRow{factors: factors, open: true},
		disposal: supplied.disposal, redemptionUse: supplyNoOpenRedemption}

	for _, row := range []struct {
		name                string
		method              r50SyntheticMethodAssessment
		paid                int64
		wantFinal, wantFull bool
	}{
		{"S1 receipt only", r50SyntheticMethodAssessment{method: "S1", matched: true, noDispute: true}, 4, false, false},
		{"S1 canonical partial", r50SyntheticMethodAssessment{method: "S1", matched: true, canonical: true, noDispute: true}, 2, true, false},
		{"S1 canonical complete", r50SyntheticMethodAssessment{method: "S1", matched: true, canonical: true, noDispute: true}, 4, true, true},
		{"S2 capture provisional", r50SyntheticMethodAssessment{method: "S2", matched: true, captured: true, noDispute: true, reconciled: true}, 4, false, false},
		{"S2 closed window reconciled", r50SyntheticMethodAssessment{method: "S2", matched: true, captured: true, windowClosed: true, noDispute: true, reconciled: true}, 4, true, true},
		{"S3 document only", r50SyntheticMethodAssessment{method: "S3", noDispute: true}, 4, false, false},
		{"S3 matched receiving evidence", r50SyntheticMethodAssessment{method: "S3", matched: true, receivingEvidence: true, noDispute: true, reconciled: true}, 4, true, true},
	} {
		t.Run(row.name, func(t *testing.T) {
			final := row.method.final()
			require.Equal(t, row.wantFinal, final)
			// Equal quantity is meaningful only with the source's method
			// finality. Provisional payment and partial final payment remain
			// unfulfilled for this exact unit-selection fixture.
			policy := supplied
			policy.fulfilmentBound = final && row.paid == body.quantity.Int64()
			require.Equal(t, row.wantFull, policy.fulfilmentBound)
			err := validateSupplyProgramme(codec, body, view, policy, observation, 1, 16)
			if row.wantFull {
				require.NoError(t, err)
			} else {
				require.ErrorIs(t, err, errSupplyAccounting)
			}
		})
	}
}
