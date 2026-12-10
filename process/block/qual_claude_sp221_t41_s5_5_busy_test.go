package block_test

import (
	"errors"
	"sync/atomic"
	"testing"

	"github.com/multiversx/mx-chain-core-go/data"
	"github.com/multiversx/mx-chain-core-go/data/block"
	"github.com/multiversx/mx-chain-core-go/data/endProcess"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/multiversx/mx-chain-go/common"
	"github.com/multiversx/mx-chain-go/common/holders"
	"github.com/multiversx/mx-chain-go/process"
	processBlock "github.com/multiversx/mx-chain-go/process/block"
	"github.com/multiversx/mx-chain-go/state"
	"github.com/multiversx/mx-chain-go/statusHandler"
	"github.com/multiversx/mx-chain-go/vm"
)

// SP2-21 T41-S5-5 (Tracker L54): "Retain existing fail-closed busy behavior;
// actual scheduler/factory ownership must establish absence of conflicting
// candidate work." IA-05 (Architecture L11108): "no canonical partial
// mutation". Plan L515: "original and rollback errors retained and no partial
// state commit".
//
// The block processors, the account stores and the process status handler
// are the native implementations. The classification owner and the finality
// import below are labelled recording doubles: the classification owner's
// BeginExecution is where the real ProcessBlockProposal of candidate 1 hands
// control over, after it took the native busy state, so the conflicting work
// runs while candidate 1 is in flight. The candidate's first writes are made
// there by the test (labelled), not by a regulated transaction.

var errQualClaudeT41Candidate1Stopped = errors.New("labelled: candidate 1 stops after its in-flight window")

type qualClaudeT41Owner struct {
	begins, commits int
	inFlight        func() error
}

func (o *qualClaudeT41Owner) BeginExecution() error {
	o.begins++
	if o.inFlight == nil {
		return nil
	}
	run := o.inFlight
	o.inFlight = nil
	return run()
}
func (o *qualClaudeT41Owner) Committed() error     { o.commits++; return nil }
func (o *qualClaudeT41Owner) IsInterfaceNil() bool { return o == nil }

type qualClaudeT41Import struct {
	begins, prepares int
	ends             []bool
}

func (i *qualClaudeT41Import) BeginBlock(data.HeaderHandler, []byte) error { i.begins++; return nil }
func (i *qualClaudeT41Import) EndBlock(committed bool)                     { i.ends = append(i.ends, committed) }
func (i *qualClaudeT41Import) IsInterfaceNil() bool                        { return i == nil }
func (i *qualClaudeT41Import) PrepareRegistrationApplicationCommit([]byte) error {
	i.prepares++
	return nil
}

type qualClaudeT41Node struct {
	chain      string
	user, peer *qualSP221BlockStore
	status     common.ProcessStatusHandler
	stop       chan endProcess.ArgEndProcess
	owner      *qualClaudeT41Owner
	imp        *qualClaudeT41Import
	processor  process.BlockProcessor
}

// qualClaudeT41Processor builds a native processor over the given stores and
// the given (shared) native process status handler.
func qualClaudeT41Processor(t *testing.T, chain string, user, peer *qualSP221BlockStore, status common.ProcessStatusHandler,
	owner *qualClaudeT41Owner, imp *qualClaudeT41Import, stop chan endProcess.ArgEndProcess) process.BlockProcessor {
	t.Helper()
	var reads atomic.Int64
	c, d, b, s := createMockComponentHolders()
	c.ProcessStatusHandlerField = status
	if chain == "meta" {
		args := createMockMetaArguments(c, d, b, s)
		args.AccountsDB[state.UserAccountsState], args.AccountsDB[state.PeerAccountsState] = user, peer
		args.DRWAClassification, args.DRWAFinalityImport = owner, imp
		qualDRWAObserveStop(&args.ArgBaseProcessor, stop, &reads)
		processor, err := processBlock.NewMetaProcessor(args)
		require.NoError(t, err)
		return processor
	}
	args := CreateMockArgumentsMultiShard(c, d, b, s)
	args.AccountsDB[state.UserAccountsState], args.AccountsDB[state.PeerAccountsState] = user, peer
	args.DRWAClassification, args.DRWAFinalityImport = owner, imp
	qualDRWAObserveStop(&args.ArgBaseProcessor, stop, &reads)
	processor, err := processBlock.NewShardProcessor(args)
	require.NoError(t, err)
	return processor
}

func qualClaudeT41NewNode(t *testing.T, chain string) *qualClaudeT41Node {
	t.Helper()
	n := &qualClaudeT41Node{chain: chain, user: qualSP221NewBlockStore(t), peer: qualSP221NewBlockStore(t),
		status: statusHandler.NewProcessStatusHandler(), stop: make(chan endProcess.ArgEndProcess, 1),
		owner: &qualClaudeT41Owner{}, imp: &qualClaudeT41Import{}}
	n.processor = qualClaudeT41Processor(t, chain, n.user, n.peer, n.status, n.owner, n.imp, n.stop)
	return n
}

func (n *qualClaudeT41Node) header(nonce uint64) data.HeaderHandler {
	if n.chain == "meta" {
		return &block.MetaBlockV3{Nonce: nonce}
	}
	return &block.HeaderV3{Nonce: nonce}
}

type qualClaudeT41Journals struct{ user, peer int }

func (n *qualClaudeT41Node) journals() qualClaudeT41Journals {
	return qualClaudeT41Journals{n.user.JournalLen(), n.peer.JournalLen()}
}

// runInFlight starts candidate 1 through the real ProcessBlockProposal of the
// installed processor. While candidate 1 holds the native busy state and has
// uncommitted writes on both stores, conflict runs. Candidate 1 then stops
// with its own (original) error, which must be retained, and its uncommitted
// writes are reverted natively.
func (n *qualClaudeT41Node) runInFlight(t *testing.T, conflict func(before qualClaudeT41Journals)) {
	t.Helper()
	entered := false
	n.owner.inFlight = func() error {
		entered = true
		require.False(t, n.status.TrySetBusy("labelled probe"), "candidate 1 holds the native busy state")
		n.user.credit(t, qualSP221BlockMarker, 5)
		n.peer.credit(t, qualSP221BlockMarker, 5)
		before := n.journals()
		require.NotZero(t, before.user)
		require.NotZero(t, before.peer)
		conflict(before)
		return errQualClaudeT41Candidate1Stopped
	}
	_, err := n.processor.ProcessBlockProposal(n.header(1), []byte("candidate 1"), &block.Body{})
	require.True(t, entered, "candidate 1 reached its in-flight window")
	assert.ErrorIs(t, err, errQualClaudeT41Candidate1Stopped, "candidate 1's original error is retained")
	require.True(t, n.status.TrySetBusy("labelled probe"), "candidate 1 released the native busy state")
	n.status.SetIdle()
}

// requireNoPartialCommit reverts candidate 1's uncommitted writes natively and
// requires both stores to be exactly at the committed root from before it.
func (n *qualClaudeT41Node) requireNoPartialCommit(t *testing.T) {
	t.Helper()
	for name, store := range map[string]*qualSP221BlockStore{"user": n.user, "peer": n.peer} {
		require.NoError(t, store.AccountsDB.RevertToSnapshot(0), name)
		assert.Zero(t, store.balance(t, qualSP221BlockMarker), "%s: no partial state of candidate 1 was committed", name)
		root, err := store.RootHash()
		require.NoError(t, err)
		assert.Equal(t, store.root, root, "%s: the committed root is unchanged", name)
		assert.Zero(t, store.JournalLen(), name)
	}
	qualDRWAAssertStop(t, n.stop, false)
}

// acceptedCommit is the paired accepted control: through the installed
// processor, with no candidate in flight, the native commit is admitted.
func (n *qualClaudeT41Node) acceptedCommit(t *testing.T, owner *qualClaudeT41Owner, imp *qualClaudeT41Import) {
	t.Helper()
	commits, ends := owner.commits, len(imp.ends)
	n.user.credit(t, qualSP221BlockHolder, 1)
	n.peer.credit(t, qualSP221BlockHolder, 1)
	require.NoError(t, n.processor.CommitBlockProposalState(n.header(2), []byte("accepted candidate")))
	require.Equal(t, commits+1, owner.commits)
	require.Len(t, imp.ends, ends+1)
	require.True(t, imp.ends[ends])
	for name, store := range map[string]*qualSP221BlockStore{"user": n.user, "peer": n.peer} {
		require.Zero(t, store.JournalLen(), name)
		root, err := store.RootHash()
		require.NoError(t, err)
		require.NotEqual(t, store.root, root, name)
		require.NoError(t, store.RecreateTrie(holders.NewDefaultRootHashesHolder(root)))
		require.EqualValues(t, 11, store.balance(t, qualSP221BlockHolder), name)
		require.Zero(t, store.balance(t, qualSP221BlockMarker), name)
	}
	qualDRWAAssertStop(t, n.stop, false)
}

var qualClaudeT41Chains = []string{"shard", "meta"}

// Boundary baseProcess.go:937-958 (drwaExecutionError) at the proposal entry:
// a second candidate arriving while candidate 1 is in flight passes the
// healthy rollback status and is refused by the native busy exclusion. It
// begins nothing and changes neither store.
func TestQualClaudeSP221T41S55SecondCandidateIsRefusedBusy(t *testing.T) {
	for _, chain := range qualClaudeT41Chains {
		t.Run(chain, func(t *testing.T) {
			n := qualClaudeT41NewNode(t, chain)
			n.runInFlight(t, func(before qualClaudeT41Journals) {
				result, err := n.processor.ProcessBlockProposal(n.header(2), []byte("candidate 2"), &block.Body{})
				assert.Equal(t, process.ErrBlockProcessorBusy, err)
				assert.Nil(t, result)
				assert.Equal(t, before, n.journals(), "candidate 2 wrote and reverted nothing")
				assert.Equal(t, 1, n.owner.begins, "candidate 2 began no DRWA execution")
				assert.Zero(t, n.owner.commits)
				assert.Empty(t, n.imp.ends)
			})
			n.requireNoPartialCommit(t)
			require.Equal(t, 1, n.owner.begins)

			// Accepted control: with no candidate in flight the same entry
			// passes the rollback status and the busy exclusion and begins.
			_, err := n.processor.ProcessBlockProposal(n.header(2), []byte("candidate 2"), &block.Body{})
			require.NotErrorIs(t, err, process.ErrBlockProcessorBusy)
			require.Equal(t, 2, n.owner.begins)
			require.True(t, n.status.TrySetBusy("labelled probe"))
			n.status.SetIdle()
			for _, store := range []*qualSP221BlockStore{n.user, n.peer} {
				require.NoError(t, store.AccountsDB.RevertToSnapshot(0))
			}
			n.acceptedCommit(t, n.owner, n.imp)
		})
	}
}

// Boundary baseProcess.go:937-958 (drwaExecutionError) when candidate 1's
// per-transaction rollback failed while it is in flight: the conflicting
// second candidate is refused, the original rollback error stays available,
// and nothing of candidate 1 is committed.
func TestQualClaudeSP221T41S55SecondCandidateAfterInFlightRollbackFailure(t *testing.T) {
	for _, chain := range qualClaudeT41Chains {
		t.Run(chain, func(t *testing.T) {
			n := qualClaudeT41NewNode(t, chain)
			n.runInFlight(t, func(_ qualClaudeT41Journals) {
				n.user.failTransactionRollback(t)
				failed := n.journals()
				_, err := n.processor.ProcessBlockProposal(n.header(2), []byte("candidate 2"), &block.Body{})
				// Only the native busy owner may contain candidate 1's failure:
				// candidate 2 is refused busy with the rollback errors retained,
				// and neither restores the stores nor ends candidate 1's import.
				assert.ErrorIs(t, err, process.ErrBlockProcessorBusy)
				assert.ErrorIs(t, err, vm.ErrDRWAExecution)
				assert.ErrorIs(t, err, state.ErrRollbackFailed)
				assert.ErrorIs(t, err, state.ErrSnapshotValueOutOfBounds, "the original rollback error is retained")
				assert.Equal(t, failed, n.journals(), "a non-owner restores nothing while candidate 1 is in flight")
				assert.Error(t, n.user.RollbackFailure(), "the failure stays for the busy owner")
				assert.Equal(t, 1, n.owner.begins)
				assert.Zero(t, n.owner.commits)
				assert.Empty(t, n.imp.ends, "a non-owner does not end candidate 1's import")
			})
			n.requireNoPartialCommit(t)
			require.NoError(t, n.user.RollbackFailure())
			n.acceptedCommit(t, n.owner, n.imp)
		})
	}
}
