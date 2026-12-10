package drwa

import (
	"math/big"
	"testing"

	"github.com/stretchr/testify/require"
)

func syntheticD31Snapshot() claimAttributionSnapshot {
	return claimAttributionSnapshot{
		programme: "synthetic-sp2-03-programme-1", version: 1,
		entries: []claimAttributionEntry{
			{"claim-A", "investor-A", "TEST-abcdef", 0, 10, big.NewInt(3), attributionUnfulfilled},
			{"claim-B", "investor-B", "TEST-abcdef", 0, 20, big.NewInt(2), attributionFulfilledNotBurned},
			{"effect-C", "investor-B", "TEST-abcdef", 0, 20, big.NewInt(4), attributionPendingEffect},
			{"reservation-D", "investor-A", "TEST-abcdef", 0, 10, big.NewInt(1), attributionCapacityReservation},
		},
	}
}

func TestQualR24SP248D31DetachedCorrection(t *testing.T) {
	before := syntheticD31Snapshot()
	merged := syntheticD31Snapshot()
	merged.version, merged.predecessor = 2, 1
	for i := range merged.entries {
		merged.entries[i].subject = "merged-investor"
	}
	require.NoError(t, validateClaimAttributionCorrection(before, merged, 4, 8))
	split := syntheticD31Snapshot()
	split.version, split.predecessor = 3, 2
	split.entries[0], split.entries[3] = split.entries[3], split.entries[0]
	require.NoError(t, validateClaimAttributionCorrection(merged, split, 4, 8))
	require.Equal(t, syntheticD31Snapshot(), before, "detached reconciliation must not modify earlier evidence")

	// Even a structurally conserving correction supplies neither a
	// competent controller nor an authorization.
	_, codec := qualRemainingCodec(t)
	require.ErrorIs(t, withOpenRedemptionApproval(codec, nil, redemptionControlSubject{}, 0,
		redemptionControlRequest{action: redemptionCollect, quantity: big.NewInt(1)}, 8,
		func(redemptionControlRequest) error {
			t.Fatal("detached attribution must not authorize collection")
			return nil
		}), errSupplyAccounting)
}

func TestQualR24SP248D31DetachedCorrectionRefusals(t *testing.T) {
	for name, mutate := range map[string]func(*claimAttributionSnapshot, *claimAttributionSnapshot){
		"missing programme":    func(b, _ *claimAttributionSnapshot) { b.programme = "" },
		"wrong programme":      func(_, a *claimAttributionSnapshot) { a.programme = "other" },
		"zero predecessor":     func(b, _ *claimAttributionSnapshot) { b.version = 0 },
		"wrong predecessor":    func(_, a *claimAttributionSnapshot) { a.predecessor++ },
		"stale version":        func(_, a *claimAttributionSnapshot) { a.version = 1 },
		"empty history":        func(b, a *claimAttributionSnapshot) { b.entries, a.entries = nil, nil },
		"lost reservation":     func(_, a *claimAttributionSnapshot) { a.entries = a.entries[:3] },
		"duplicate original":   func(b, _ *claimAttributionSnapshot) { b.entries[1].original = b.entries[0].original },
		"duplicate successor":  func(_, a *claimAttributionSnapshot) { a.entries[1].original = a.entries[0].original },
		"unknown original":     func(_, a *claimAttributionSnapshot) { a.entries[0].original = "another" },
		"empty identity":       func(b, _ *claimAttributionSnapshot) { b.entries[0].original = "" },
		"unresolved split":     func(_, a *claimAttributionSnapshot) { a.entries[0].subject = "" },
		"missing token":        func(b, _ *claimAttributionSnapshot) { b.entries[0].token = "" },
		"changed token":        func(_, a *claimAttributionSnapshot) { a.entries[0].token = "DIFF-abcdef" },
		"changed nonce":        func(_, a *claimAttributionSnapshot) { a.entries[0].nonce++ },
		"changed lot age":      func(_, a *claimAttributionSnapshot) { a.entries[0].lotAcquired++ },
		"invalid kind":         func(b, _ *claimAttributionSnapshot) { b.entries[0].kind = 0 },
		"unrecognized kind":    func(b, _ *claimAttributionSnapshot) { b.entries[0].kind = 255 },
		"changed claim status": func(_, a *claimAttributionSnapshot) { a.entries[0].kind = attributionFulfilledNotBurned },
		"changed quantity":     func(_, a *claimAttributionSnapshot) { a.entries[0].quantity.SetInt64(2) },
		"zero quantity":        func(b, _ *claimAttributionSnapshot) { b.entries[0].quantity.SetInt64(0) },
		"negative quantity":    func(b, _ *claimAttributionSnapshot) { b.entries[0].quantity.SetInt64(-1) },
		"missing quantity":     func(b, _ *claimAttributionSnapshot) { b.entries[0].quantity = nil },
	} {
		t.Run(name, func(t *testing.T) {
			before, after := syntheticD31Snapshot(), syntheticD31Snapshot()
			after.version, after.predecessor = 2, 1
			mutate(&before, &after)
			require.ErrorIs(t, validateClaimAttributionCorrection(before, after, 4, 8), errSupplyAccounting)
		})
	}
	before, after := syntheticD31Snapshot(), syntheticD31Snapshot()
	after.version, after.predecessor = 2, 1
	require.ErrorIs(t, validateClaimAttributionCorrection(before, after, 3, 8), errSupplyAccounting)
	before.entries[0].quantity.SetInt64(256)
	require.ErrorIs(t, validateClaimAttributionCorrection(before, after, 4, 1), errSupplyAccounting)
}
