package drwa

import (
	"math/big"
	"testing"

	"github.com/stretchr/testify/require"
)

// TestQualSP217NominalSupplyModelV1 compares the real detached accounting
// component with an independently defined integer model of the cumulative
// issuance and live-supply quantities. These are illustrative units; neither
// the cap nor the width is a selected programme parameter. Authority, actual
// holder records and journal integration remain the consuming rows' duties.
func TestQualSP217NominalSupplyModelV1(t *testing.T) {
	const capUnits, depth, width = 3, 4, 32
	type model struct {
		issued, live, nonce int64
	}
	type step struct {
		increase bool
		units    int64
	}
	edges := 0
	var visit func(model, *supplyAccounting, int)
	visit = func(want model, actual *supplyAccounting, remaining int) {
		t.Helper()
		require.Zero(t, actual.cumulativeIssued.Cmp(big.NewInt(want.issued)))
		require.Zero(t, actual.liveSupply.Cmp(big.NewInt(want.live)))
		require.Equal(t, uint64(want.nonce), actual.nextSupplyNonce)
		if remaining == 0 {
			return
		}
		// Enumerate only lawful nominal arithmetic steps. Each expected
		// successor is computed from the mathematical conservation relation,
		// never from the production result.
		var actions []step
		for n := int64(1); n <= capUnits-want.issued; n++ {
			actions = append(actions, step{true, n})
		}
		for n := int64(1); n <= want.live; n++ {
			actions = append(actions, step{false, n})
		}
		for _, action := range actions {
			next := want
			if action.increase {
				next.issued += action.units
				next.live += action.units
			} else {
				next.live -= action.units
			}
			next.nonce++
			observed, err := actual.advance(uint64(want.nonce), action.increase,
				big.NewInt(action.units), big.NewInt(capUnits), width)
			require.NoError(t, err)
			require.Zero(t, actual.cumulativeIssued.Cmp(big.NewInt(want.issued)))
			require.Zero(t, actual.liveSupply.Cmp(big.NewInt(want.live)))
			require.Equal(t, uint64(want.nonce), actual.nextSupplyNonce)
			edges++
			visit(next, observed, remaining-1)
		}
	}
	visit(model{}, newSupplyAccounting(), depth)
	require.Equal(t, 50, edges)
}
