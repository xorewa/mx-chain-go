package drwa

import (
	"math/big"
	"testing"

	"github.com/stretchr/testify/require"
)

// D31 reference using only detached, independently labelled observations.
// A correction to the attribution of existing obligations must not change
// their identity, quantity or settlement status. This exercises the existing
// exposure arithmetic; it is not an authoritative identity correction,
// payment proof, all-path controller or native approval.
func TestQualR24SP248ClaimContinuityReference(t *testing.T) {
	type claim struct {
		id                     string
		unfulfilled, fulfilled int64
	}
	observed := []claim{
		{"synthetic-claim-A", 3, 0},
		{"synthetic-claim-B", 0, 2},
	}
	// The first amount remains unfulfilled after default, an unproved
	// non-cash discharge, or an ambiguous payment. The second is already
	// method-final but not canonically burned.
	for _, stage := range []struct {
		name     string
		subjects []string
		want     map[string][2]int64
	}{
		{"before correction", []string{"synthetic-investor-X", "synthetic-investor-Y"}, map[string][2]int64{"synthetic-investor-X": {3, 0}, "synthetic-investor-Y": {0, 2}}},
		{"merged attribution", []string{"synthetic-investor-Z", "synthetic-investor-Z"}, map[string][2]int64{"synthetic-investor-Z": {3, 2}}},
		{"split attribution", []string{"synthetic-investor-X", "synthetic-investor-Y"}, map[string][2]int64{"synthetic-investor-X": {3, 0}, "synthetic-investor-Y": {0, 2}}},
		{"provider restart with unresolved identity", []string{"", ""}, map[string][2]int64{"": {3, 2}}},
	} {
		t.Run(stage.name, func(t *testing.T) {
			// These associations are only an independent expected vector;
			// unresolved association does not make the obligation disappear.
			require.Len(t, stage.subjects, len(observed))
			held := big.NewInt(8)
			unfulfilled, fulfilled := big.NewInt(0), big.NewInt(0)
			ids := map[string]bool{}
			grouped := map[string][2]int64{}
			for i, c := range observed {
				require.False(t, ids[c.id])
				ids[c.id] = true
				q := grouped[stage.subjects[i]]
				q[0] += c.unfulfilled
				q[1] += c.fulfilled
				grouped[stage.subjects[i]] = q
			}
			require.Len(t, ids, 2)
			require.Equal(t, stage.want, grouped)
			for _, q := range grouped {
				unfulfilled.Add(unfulfilled, big.NewInt(q[0]))
				fulfilled.Add(fulfilled, big.NewInt(q[1]))
			}
			require.Equal(t, int64(3), unfulfilled.Int64())
			require.Equal(t, int64(2), fulfilled.Int64())
			// A still-pending outbound obligation is counted independently
			// without claiming that a debit has happened.
			got, err := measureOpenRedemptionExposure(held, unfulfilled, fulfilled, big.NewInt(4), 8)
			require.NoError(t, err)
			require.Equal(t, big.NewInt(5), got.controlledRequired)
			require.Equal(t, big.NewInt(4), got.settledAvailable)
			require.Equal(t, big.NewInt(1), got.shortfall)
			// No competent acceptance: a detached quantity or association
			// cannot confer collection, payout, burn or release permission.
			_, codec := qualRemainingCodec(t)
			for _, action := range []redemptionControlAction{redemptionCollect, redemptionPay, redemptionBurn, redemptionRelease} {
				approved := false
				err := withOpenRedemptionApproval(codec, nil, redemptionControlSubject{}, 0,
					redemptionControlRequest{action: action, quantity: big.NewInt(2)}, 8,
					func(redemptionControlRequest) error { approved = true; return nil })
				require.ErrorIs(t, err, errSupplyAccounting)
				require.False(t, approved)
			}
		})
	}
	require.Equal(t, []claim{{"synthetic-claim-A", 3, 0}, {"synthetic-claim-B", 0, 2}}, observed)
}
