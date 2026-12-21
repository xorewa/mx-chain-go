package block_test

import (
	"bytes"
	"fmt"
	"testing"

	"github.com/multiversx/mx-chain-core-go/data/block"
	"github.com/stretchr/testify/require"

	"github.com/multiversx/mx-chain-go/process"
)

// SP2-21 21.1 (P-05/IA-05, Architecture F.2.1 and IA-05): the auxiliary
// BlockProcessor entries that TestQualX76SP221BlockProcessorInterfaceCensus
// leaves outside the native candidate lease. Their production callers run
// beside the asynchronous executor by upstream design: consensus prepares and
// verifies the next proposal on the separate proposal accounts adapter while
// the executor holds the busy state for the previous header, and the executor
// and sync bootstrapper prune and restore pools around it. For each entry:
//
//   - while candidate 1 (ProcessBlockProposal, the executor caller) holds the
//     lease with uncommitted writes on both native stores, healthy or after a
//     failed native revert, the entry changes neither store, neither journal,
//     no marker, no DRWA owner or import counter, and leaves the identical
//     retained rollback failure in place: no canonical partial mutation and no
//     masking of the failure that refuses the next owned entry;
//   - its outcome is exactly the outcome of the same call on an idle node: the
//     DRWA lease adds no refusal to these callers, so a consensus node keeps
//     preparing and verifying proposals while execution is in flight, as
//     upstream does. A lease on OnProposedBlock (aa1afec10e6, not integrated)
//     would refuse it with ErrBlockProcessorBusy here.
type qualSixSP221AuxiliaryEntry struct {
	name   string
	caller string
	call   func(n *qualClaudeNONode) error
}

func qualSixSP221AuxiliaryEntries() []qualSixSP221AuxiliaryEntry {
	return []qualSixSP221AuxiliaryEntry{
		{name: "OnProposedBlock", caller: "consensus/spos/bls/v2/subroundBlock.go:263; process/block/shardblockProposal.go:288",
			call: func(n *qualClaudeNONode) error {
				return n.processor.OnProposedBlock(&block.Body{}, n.v3(2), []byte("next proposal"))
			}},
		{name: "OnBackfilledBlock", caller: "process/sync/baseSync.go:1620",
			call: func(n *qualClaudeNONode) error {
				return n.processor.OnBackfilledBlock(&block.Body{}, n.v3(2), []byte("backfilled"))
			}},
		{name: "OnExecutedBlock", caller: "process/sync/storageBootstrap/baseStorageBootstrapper.go:645",
			call: func(n *qualClaudeNONode) error {
				return n.processor.OnExecutedBlock(n.blocks.GetGenesisHeader(), n.user.root)
			}},
		{name: "VerifyBlockProposal", caller: "consensus/spos/bls/v2/subroundBlock.go:1041; process/sync/baseSync.go:1471",
			call: func(n *qualClaudeNONode) error {
				return n.processor.VerifyBlockProposal(n.v3(1), &block.Body{}, qualClaudeNOHaveTime)
			}},
		{name: "PruneStateOnRollback", caller: "process/sync/baseSync.go:2343",
			call: func(n *qualClaudeNONode) error {
				// A rolled-back header whose roots differ from the genesis. The
				// fixture stores have pruning disabled, so this call stops at
				// IsPruningEnabled; TestQualSixSP221PruningBesideRetainedRollbackFailure
				// (state) drives CancelPrune and PruneTrie on a failed store.
				current := n.legacy(1)
				switch h := current.(type) {
				case *block.Header:
					h.RootHash = bytes.Repeat([]byte{0x5a}, 32)
				case *block.MetaBlock:
					h.RootHash = bytes.Repeat([]byte{0x5a}, 32)
					h.ValidatorStatsRootHash = bytes.Repeat([]byte{0x5b}, 32)
				}
				n.processor.PruneStateOnRollback(current, []byte("rolled back"), n.blocks.GetGenesisHeader(), n.genesisHash)
				return nil
			}},
		{name: "PruneTrieAsyncHeader", caller: "process/asyncExecution/headersExecutor.go:414",
			call: func(n *qualClaudeNONode) error {
				n.processor.PruneTrieAsyncHeader()
				return nil
			}},
		{name: "DiscardStateAccessesForHeader", caller: "process/asyncExecution/headersExecutor.go:396",
			call: func(n *qualClaudeNONode) error {
				n.processor.DiscardStateAccessesForHeader([]byte("discarded"))
				return nil
			}},
		{name: "RestoreBlockIntoPools", caller: "process/sync/baseSync.go:2350,2388",
			call: func(n *qualClaudeNONode) error {
				return n.processor.RestoreBlockIntoPools(n.legacy(1), &block.Body{})
			}},
		{name: "RestoreBlockBodyIntoPools", caller: "process/sync/storageBootstrap/baseStorageBootstrapper.go:890",
			call: func(n *qualClaudeNONode) error {
				return n.processor.RestoreBlockBodyIntoPools(&block.Body{})
			}},
	}
}

func TestQualSixSP221AuxiliaryCallersBesideNativeCandidate(t *testing.T) {
	for _, chain := range qualClaudeT41Chains {
		for _, entry := range qualSixSP221AuxiliaryEntries() {
			// The outcome of the same call with no candidate in flight.
			idle := qualClaudeNONewNode(t, chain, false)
			want := entry.call(idle)
			idle.requireCommitted(t)
			idle.requireIdle(t)

			for _, failing := range []bool{false, true} {
				entry, failing := entry, failing
				t.Run(fmt.Sprintf("%s/%s/failing=%v", chain, entry.name, failing), func(t *testing.T) {
					n := qualClaudeNONewNode(t, chain, false)
					var got error
					w := n.concurrent(t, failing, func() qualClaudeNOResult {
						got = entry.call(n)
						return qualClaudeNOResult{err: got}
					})
					t.Logf("%s caller %s: idle %v, beside candidate 1 %v", entry.name, entry.caller, want, got)

					require.True(t, w.leaseHeld, "candidate 1 still holds the native lease")
					require.Equal(t, w.before, w.after, "both roots, both journals, the markers, the failure and every counter are unchanged")
					require.True(t, w.before.failure == w.after.failure, "the identical retained failure")
					require.NotErrorIs(t, got, process.ErrBlockProcessorBusy, "the DRWA lease adds no refusal to %s", entry.name)
					if want == nil {
						require.NoError(t, got)
					} else {
						require.EqualError(t, got, want.Error(), "the idle outcome")
					}
					if failing {
						require.Error(t, w.after.failure)
						require.True(t, n.user.RollbackFailure() == w.after.failure,
							"after candidate 1 returned, the retained failure is the one the auxiliary call left in place")
					} else {
						require.NoError(t, w.after.failure)
					}
					n.requireNoPartialCommit(t)
				})
			}
		}
	}
}
