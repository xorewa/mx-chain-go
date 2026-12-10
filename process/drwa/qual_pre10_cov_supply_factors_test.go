package drwa

import (
	"bytes"
	"testing"

	"github.com/stretchr/testify/require"
)

// Exercise only the holder-fact reader with the existing labelled synthetic
// F07 worlds. A current FINAL decision can be read successfully without
// granting the requested receive permission.
func TestQualPre10CovFirstSupplyReceivePermission(t *testing.T) {
	for _, locked := range []bool{false, true} {
		name := "receive permitted"
		if locked {
			name = "receive locked"
		}
		t.Run(name, func(t *testing.T) {
			origin := sp241SHolder(t, 0)
			c := newClaudeHolderWorldWithOrigin(t, 0, true, bytes.Clone(origin))
			c.flags = []byte{1, 1, 1, 0, 0}
			if locked {
				c.flags[4] = 1
			}
			views, ctx := c.bothFinal()
			defer c.clock.End(ctx)
			ceb := c.w.ceb.body
			view := lifecycleReadView{token: bytes.Clone(ceb.token), cebEpoch: ceb.epoch,
				cebHash: bytes.Clone(c.w.ceb.hash), activation: "Active", lifecycle: "SETUP",
				tokenType: ceb.tokenType, supplyOrigin: bytes.Clone(ceb.supplyOrigin),
				supplyOriginShard: ceb.supplyOriginShard, closurePlan: bytes.Clone(ceb.closurePlan)}
			require.Equal(t, origin, views[HolderEligibilityDecision].Holder)
			root, journal := qualSP224State(t, c.n.store)
			marked, _, eligibility, crime, err := c.a.NativeHolderPolicy().currentDestinationFactorsForCEB(
				ctx, view.token, view.supplyOrigin, view.cebEpoch, view.cebHash)
			require.NoError(t, err)
			require.True(t, marked)
			require.True(t, eligibility.canonicalFinal)
			require.True(t, crime.canonicalFinal)
			require.Equal(t, locked, eligibility.receiveLocked)
			err = verifyNativeFirstSupplyHolderFactors(c.a, ctx, view)
			if locked {
				require.ErrorIs(t, err, errForwardEligibilityFactor)
			} else {
				require.NoError(t, err)
			}
			after, afterJournal := qualSP224State(t, c.n.store)
			require.Equal(t, root, after)
			require.Equal(t, journal, afterJournal)
		})
	}
}
