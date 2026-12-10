package drwa

import (
	"errors"
	"testing"

	"github.com/multiversx/mx-chain-go/common/holders"
	"github.com/stretchr/testify/require"
)

// F06/A01 component evidence: the fixture host supplies synthetic proofs only.
// A retained unused outcome is preserved independently of later availability
// of the evidence required to establish the original closure.
func TestQualPre10SP245ExpiredUnusedRetainedAcrossReopen(t *testing.T) {
	f := qualSourceGrantNew(t)
	f.install(t)
	openRoots, _, err := f.owner.Commit()
	require.NoError(t, err)
	f.reopen(t, f.store)

	f.context = qualGovernedContext(t, f.clock, 1, 112)
	require.NoError(t, f.close("EXPIRED"))
	closedRoots, _, err := f.owner.Commit()
	require.NoError(t, err)
	require.NotEqual(t, openRoots[0], closedRoots[0])
	require.NoError(t, f.store.RecreateTrie(holders.NewDefaultRootHashesHolder(closedRoots[0])))
	f.reopen(t, f.store)
	f.assertState(t, "CLOSED_UNUSED", "EXPIRED", nil)

	f.host.faults["unused"] = errors.New("original non-consumption observation unavailable")
	acks := f.host.ackCalls
	for _, now := range []uint64{113, 10000} {
		f.context = qualGovernedContext(t, f.clock, 1, now)
		require.NoError(t, f.close("EXPIRED"))
		f.assertState(t, "CLOSED_UNUSED", "EXPIRED", nil)
		roots, outputs, err := f.owner.Commit()
		require.NoError(t, err)
		require.Equal(t, closedRoots, roots)
		require.Len(t, outputs, 1)
		require.Equal(t, [][]byte{[]byte("UNUSED")}, outputs[0].ReturnData)
		f.reopen(t, f.store)
	}
	require.Equal(t, acks+2, f.host.ackCalls)
	require.Zero(t, f.host.effectCalls)
	qualAssertContainmentBalance(t, f.store, 100)
}
