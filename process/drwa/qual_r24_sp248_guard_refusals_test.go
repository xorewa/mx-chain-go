package drwa

import (
	"math/big"
	"testing"

	"github.com/stretchr/testify/require"
)

// Exercise each retained validation rule independently of a mismatch in the
// other snapshot. These are detached synthetic records, never native inputs.
func TestQualR24SP248D31DetachedCorrectionGuardRefusals(t *testing.T) {
	for _, c := range []struct {
		name   string
		change func(*claimAttributionSnapshot, *claimAttributionSnapshot)
	}{
		{"CA01_both_programmes_empty", func(b, a *claimAttributionSnapshot) { b.programme, a.programme = "", "" }},
		{"CA03_zero_prior_version_with_link", func(b, a *claimAttributionSnapshot) { b.version, a.predecessor = 0, 0 }},
		{"CA12_duplicate_prior_identical_entry", func(b, a *claimAttributionSnapshot) { b.entries[1] = b.entries[0]; a.entries[1] = a.entries[0] }},
		{"CA20_duplicate_successor_identical_entry", func(_, a *claimAttributionSnapshot) { a.entries[1] = a.entries[0] }},
		{"CA22_both_originals_empty", func(b, a *claimAttributionSnapshot) { b.entries[0].original, a.entries[0].original = "", "" }},
		{"CA24_both_tokens_empty", func(b, a *claimAttributionSnapshot) { b.entries[0].token, a.entries[0].token = "", "" }},
		{"CA25_both_kinds_zero", func(b, a *claimAttributionSnapshot) { b.entries[0].kind, a.entries[0].kind = 0, 0 }},
		{"CA26_both_kinds_unknown", func(b, a *claimAttributionSnapshot) { b.entries[0].kind, a.entries[0].kind = 255, 255 }},
		{"CA29_both_quantities_zero", func(b, a *claimAttributionSnapshot) {
			b.entries[0].quantity, a.entries[0].quantity = big.NewInt(0), big.NewInt(0)
		}},
	} {
		t.Run(c.name, func(t *testing.T) {
			before, after := syntheticD31Snapshot(), syntheticD31Snapshot()
			after.version, after.predecessor = 2, 1
			c.change(&before, &after)
			require.ErrorIs(t, validateClaimAttributionCorrection(before, after, 4, 8), errSupplyAccounting)
		})
	}
}

func TestQualR24SP248SelectedAllocationCorrectionGuardRefusals(t *testing.T) {
	// A single original with exactly four synthetic units. The allocation
	// roster is independently supplied and is never an authorization.
	fixture := func() (claimAttributionSnapshot, []syntheticClaimAllocation) {
		s := claimAttributionSnapshot{programme: "synthetic-sp2-03-programme-1", version: 1,
			entries: []claimAttributionEntry{{original: "synthetic-claim", subject: "synthetic-investor", token: "TEST-abcdef", quantity: big.NewInt(4), kind: attributionUnfulfilled}}}
		a := []syntheticClaimAllocation{{"synthetic-claim", "synthetic-allocation-A", "synthetic-beneficiary-A", big.NewInt(4)}}
		return s, a
	}
	for _, c := range []struct {
		name   string
		change func(*claimAttributionSnapshot, *[]syntheticClaimAllocation)
	}{
		{"CA30_unknown_programme", func(s *claimAttributionSnapshot, _ *[]syntheticClaimAllocation) {
			s.programme = "synthetic-sp2-03-programme-unknown"
		}},
		{"CA31_zero_version", func(s *claimAttributionSnapshot, _ *[]syntheticClaimAllocation) { s.version = 0 }},
		{"CA32_empty_entries", func(s *claimAttributionSnapshot, _ *[]syntheticClaimAllocation) { s.entries = nil }},
		{"CA38_invalid_entry", func(s *claimAttributionSnapshot, _ *[]syntheticClaimAllocation) { s.entries[0].subject = "" }},
		{"CA41_empty_allocation_identity", func(_ *claimAttributionSnapshot, a *[]syntheticClaimAllocation) { (*a)[0].identity = "" }},
		{"CA44_negative_quantity", func(_ *claimAttributionSnapshot, a *[]syntheticClaimAllocation) {
			(*a)[0].quantity = big.NewInt(-1)
			*a = append(*a, syntheticClaimAllocation{"synthetic-claim", "synthetic-allocation-B", "synthetic-beneficiary-B", big.NewInt(5)})
		}},
		{"CA45_zero_quantity", func(_ *claimAttributionSnapshot, a *[]syntheticClaimAllocation) {
			*a = append(*a, syntheticClaimAllocation{"synthetic-claim", "synthetic-allocation-B", "synthetic-beneficiary-B", big.NewInt(0)})
		}},
	} {
		t.Run(c.name, func(t *testing.T) {
			s, a := fixture()
			c.change(&s, &a)
			require.ErrorIs(t, validateSyntheticClaimAllocations(s, a, 2, 8), errSupplyAccounting)
		})
	}

	t.Run("CA33_CA37_entries_bound", func(t *testing.T) {
		s, a := fixture()
		extra := s.entries[0]
		extra.original = "synthetic-claim-B"
		s.entries = append(s.entries, extra)
		a = append(a, syntheticClaimAllocation{extra.original, "synthetic-allocation-B", "synthetic-beneficiary-B", big.NewInt(4)})
		// Only detached structural acceptance at the inclusive limit.
		require.NoError(t, validateSyntheticClaimAllocations(s, a, 2, 8))
		require.ErrorIs(t, validateSyntheticClaimAllocations(s, a, 1, 8), errSupplyAccounting)
	})
	t.Run("CA35_CA36_allocations_bound", func(t *testing.T) {
		s, a := fixture()
		a[0].quantity = big.NewInt(1)
		a = append(a, syntheticClaimAllocation{"synthetic-claim", "synthetic-allocation-B", "synthetic-beneficiary-B", big.NewInt(3)})
		require.NoError(t, validateSyntheticClaimAllocations(s, a, 2, 8))
		require.ErrorIs(t, validateSyntheticClaimAllocations(s, a, 1, 8), errSupplyAccounting)
	})
}

func TestQualR24SP248SelectedHoldingsGuardRefusals(t *testing.T) {
	t.Run("HA01_unknown_programme", func(t *testing.T) {
		const p = "synthetic-sp2-03-programme-unknown"
		const subject = "synthetic-investor"
		expected := syntheticHoldingsCoordinate{p, subject, 1, 2, 3, 100}
		s := syntheticHoldingsSnapshot{programme: p, subject: subject, policyVersion: 1, recordVersion: 2, supplyVersion: 3, at: 100,
			canonicalSupply: big.NewInt(400), reconciled: true, interests: []syntheticHoldingInterest{{"synthetic-interest", subject, big.NewInt(10)}}}
		total, err := assessSyntheticHoldings(expected, s, 10, 8)
		require.ErrorIs(t, err, errSupplyAccounting)
		require.Nil(t, total)
	})
}
