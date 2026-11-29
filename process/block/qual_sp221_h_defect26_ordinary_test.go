package block_test

import (
	"sync/atomic"
	"testing"

	"github.com/multiversx/mx-chain-core-go/data/endProcess"
	"github.com/stretchr/testify/require"

	"github.com/multiversx/mx-chain-go/process"
	"github.com/multiversx/mx-chain-go/state"
	"github.com/multiversx/mx-chain-go/testscommon/integrationtests"
	"github.com/multiversx/mx-chain-go/vm"
)

// DEFECTS item 26 and owner decision entry 82 point 1 ("Ordinary nodes retain
// upstream behaviour"), at the block processor: the counterpart of
// TestQualSP221BlockEntriesContainRollbackFailure on a node that does not
// enforce DRWA. Its stores are never given the rollback status, so after a
// per-transaction revert that failed inside a block:
//   - the store reports no failure and the block processor is told of none;
//   - every entry of the block processor, on a shard and on the metachain,
//     runs natively and gives its native result - not the DRWA execution
//     error - whichever store had the failed revert;
//   - no node stop is requested, under any reason;
//   - the store is NOT restored by the block processor: it still holds the
//     mutation that was neither kept nor undone, as upstream's does;
//   - RevertBlockProposalState, the cleanup the asynchronous executor calls,
//     returns nil: the executor's rollback-failure branch is never taken.
func TestQualSP221OrdinaryNodeBlockEntriesKeepUpstreamBehaviourAfterAFailedRevert(t *testing.T) {
	ordinary := func() *qualSP221BlockStore {
		s := &qualSP221BlockStore{AccountsDB: integrationtests.CreateInMemoryShardAccountsDB()}
		s.credit(t, qualSP221BlockHolder, 10)
		root, err := s.Commit()
		require.NoError(t, err)
		s.root = root
		return s
	}
	for _, chain := range []string{"shard", "meta"} {
		for _, dirty := range []string{"user", "peer"} {
			for _, entry := range qualSP221Entries {
				t.Run(chain+"/"+dirty+"/"+entry.name, func(t *testing.T) {
					user, peer := ordinary(), ordinary()
					stop := make(chan endProcess.ArgEndProcess, 1)
					var reads atomic.Int64
					processor := qualSP221Processor(t, chain, user, peer, nil, stop, &reads)
					require.ErrorIs(t, entry.call(processor), process.ErrNilBlockHeader)

					failed := user
					if dirty == "peer" {
						failed = peer
					}
					failed.credit(t, qualSP221BlockMarker, 5)
					failed.failNext = 1
					require.Same(t, state.ErrSnapshotValueOutOfBounds, failed.RevertToSnapshot(1), "the caller's native result")
					require.NoError(t, failed.RollbackFailure(), "an ordinary store keeps no status")

					err := entry.call(processor)
					require.ErrorIs(t, err, process.ErrNilBlockHeader, "the entry ran natively")
					require.NotErrorIs(t, err, vm.ErrDRWAExecution)
					require.NotErrorIs(t, err, state.ErrRollbackFailed)
					qualDRWAAssertStop(t, stop, false)
					require.EqualValues(t, 5, failed.balance(t, qualSP221BlockMarker), "not restored by the block processor: as upstream")
					require.NoError(t, processor.RevertBlockProposalState())
				})
			}
		}
	}
}
