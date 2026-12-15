package block_test

import (
	"reflect"
	"sort"
	"testing"

	"github.com/multiversx/mx-chain-go/common"
	"github.com/multiversx/mx-chain-go/process"
	"github.com/multiversx/mx-chain-go/state"
	"github.com/multiversx/mx-chain-go/statusHandler"
	"github.com/stretchr/testify/require"
)

// This inventory makes an added BlockProcessor entry an explicit SP2-21
// review item. The eleven native execution/commit/revert callers have paired
// busy and accepted observations in qualClaudeNOEntries; the remaining
// interface entries are named here so they cannot be silently mistaken for
// covered candidate mutations. Auxiliary state and pool operations remain
// separate qualification duties on their installed callers.
func TestQualX76SP221BlockProcessorInterfaceCensus(t *testing.T) {
	owned := map[string]string{
		"ProcessBlockProposal": "C1", "CommitBlockProposalState": "C2",
		"RevertBlockProposalState": "C3", "CommitBlock": "C4/C5/C9",
		"CreateBlockProposal": "C6", "ProcessBlock": "C7",
		"CreateBlock": "C8", "ProcessScheduledBlock": "C10",
		"RevertCurrentBlock": "C11", "RevertStateToBlock": "sync/bootstrap",
	}
	auxiliary := []string{
		"Close", "CreateNewHeader", "CreateNewHeaderProposal", "DecodeBlockBody",
		"DecodeBlockHeader", "DiscardStateAccessesForHeader", "IsInterfaceNil",
		"MarshalizedDataToBroadcast", "NonceOfFirstCommittedBlock", "OnBackfilledBlock",
		"OnExecutedBlock", "OnProposedBlock", "ProposedDirectSentTransactionsToBroadcast",
		"PruneStateOnRollback", "PruneTrieAsyncHeader", "RestoreBlockBodyIntoPools",
		"RestoreBlockIntoPools", "SetNumProcessedObj",
		"VerifyBlockProposal",
	}
	actual := make([]string, 0)
	iface := reflect.TypeOf((*process.BlockProcessor)(nil)).Elem()
	for i := 0; i < iface.NumMethod(); i++ {
		actual = append(actual, iface.Method(i).Name)
	}
	want := make([]string, 0, len(owned)+len(auxiliary))
	for name := range owned {
		want = append(want, name)
	}
	want = append(want, auxiliary...)
	sort.Strings(want)
	require.Equal(t, want, actual, "a native processor entry was added or removed; review candidate ownership")

	for _, chain := range []string{"shard", "meta"} {
		seen := make(map[string]bool)
		for _, entry := range qualClaudeNOEntries(chain) {
			require.NotEmpty(t, entry.caller, entry.census)
			require.NotNil(t, entry.call, entry.census)
			require.NotNil(t, entry.accept, entry.census)
			require.False(t, seen[entry.census], "duplicate native caller census")
			seen[entry.census] = true
		}
		for _, census := range []string{"C1", "C2", "C3", "C4/C9", "C5", "C6", "C7", "C8", "C10", "C11"} {
			require.True(t, seen[census], "%s missing %s native caller", chain, census)
		}
		require.Len(t, seen, 10)
	}
}

type qualX76SP221LeaseTransition struct {
	common.ProcessStatusHandler
	after func()
}

func (s *qualX76SP221LeaseTransition) TrySetBusy(reason string) bool {
	ok := s.ProcessStatusHandler.TrySetBusy(reason)
	if ok && s.after != nil {
		f := s.after
		s.after = nil
		f()
	}
	return ok
}

// A native store can report a rollback failure between the entry check and
// lease acquisition. The recheck under the lease must refuse trie recreation.
func TestQualX76SP221SyncRevertRechecksAfterLease(t *testing.T) {
	for _, chain := range []string{"shard", "meta"} {
		t.Run(chain, func(t *testing.T) {
			status := &qualX76SP221LeaseTransition{ProcessStatusHandler: statusHandler.NewProcessStatusHandler()}
			n := qualClaudeNONewNodeWithStatus(t, chain, true, status)
			before := n.state(t)
			var injected error
			status.after = func() { injected = qualClaudeNOFailRollback(n.user) }
			err := n.processor.RevertStateToBlock(n.legacy(1), n.user.root)
			require.NoError(t, injected)
			require.ErrorIs(t, err, state.ErrSnapshotValueOutOfBounds)
			restored := n.state(t)
			require.Equal(t, before.userRoot, restored.userRoot)
			require.Equal(t, before.peerRoot, restored.peerRoot)
			require.Zero(t, restored.journals.user)
			require.Equal(t, []bool{false}, restored.importEnds)
			require.True(t, status.TrySetBusy("lease released"))
			status.SetIdle()
		})
	}
}

// The sync/bootstrap revert entry recreates account tries (and on meta the
// validator state). It must not overtake an executing DRWA candidate or
// release that candidate's lease. Both native stores and chain forms are used.
func TestQualX76SP221NativeSyncRevertOwnsCandidateLease(t *testing.T) {
	for _, chain := range []string{"shard", "meta"} {
		t.Run(chain, func(t *testing.T) {
			n := qualClaudeNONewNode(t, chain, true)
			before := n.state(t)
			require.True(t, n.status.TrySetBusy("candidate executing"))
			err := n.processor.RevertStateToBlock(n.legacy(1), n.user.root)
			require.ErrorIs(t, err, process.ErrBlockProcessorBusy)
			require.Equal(t, before, n.state(t), "sync revert cannot change either native store")
			require.False(t, n.status.TrySetBusy("candidate lease retained"))
			n.status.SetIdle()
			require.True(t, n.status.TrySetBusy("candidate lease released"))
			n.status.SetIdle()
			require.NoError(t, n.processor.RevertStateToBlock(n.legacy(1), n.user.root))
			require.Equal(t, before, n.state(t), "healthy native sync revert is a same-root operation")
			require.True(t, n.status.TrySetBusy("sync revert lease released"))
			n.status.SetIdle()
			require.NoError(t, qualClaudeNOFailRollback(n.user))
			err = n.processor.RevertStateToBlock(n.legacy(1), n.user.root)
			require.ErrorIs(t, err, state.ErrSnapshotValueOutOfBounds)
			restored := n.state(t)
			require.Equal(t, before.userRoot, restored.userRoot)
			require.Equal(t, before.peerRoot, restored.peerRoot)
			require.Zero(t, restored.journals.user)
			require.Zero(t, restored.journals.peer)
			require.Equal(t, []bool{false}, restored.importEnds)
			require.NoError(t, n.processor.RevertStateToBlock(n.legacy(1), n.user.root),
				"a successful committed-root reconstruction permits the next native operation")
			require.Equal(t, restored, n.state(t))
		})
	}
}
