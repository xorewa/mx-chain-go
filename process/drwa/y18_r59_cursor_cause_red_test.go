package drwa

import (
	"testing"

	"github.com/multiversx/mx-chain-go/vm"
	"github.com/stretchr/testify/require"
)

func TestY18R59InitialShardCursorRetainsStoreCause(t *testing.T) {
	x := newInitialShardHistoryFixture(t, true)
	x.f.args.Source = &claudeShardCursorReadFault{x.source}
	_, err := x.f.loadShardHistoryCursor()
	require.Equal(t, vm.DRWANodeLocal, vm.ClassOfDRWAError(err))
	require.ErrorIs(t, err, errClaudeCursorStore, "the local cursor read cause must survive")
}

func TestY18R59InitialShardPendingCarrierRetainsStoreCause(t *testing.T) {
	x := newInitialShardHistoryFixture(t, true)
	fault := &claudeShardPendingFault{initialShardHistoryFixtureSource: x.source, err: errClaudeCursorStore}
	x.f.args.Source = fault
	reader := &nativeInitialShardMetaReader{owner: x.f, source: fault, remaining: x.f.args.RecipientEvidenceBytes}
	cursor := &initialShardHistoryCursor{Identity: x.f.args.Hasher.Compute("identity")}
	_, err := reader.readShardPending(cursor, x.origin)
	require.Equal(t, vm.DRWANodeLocal, vm.ClassOfDRWAError(err))
	require.ErrorIs(t, err, errClaudeCursorStore, "the local pending-carrier read cause must survive")
}
