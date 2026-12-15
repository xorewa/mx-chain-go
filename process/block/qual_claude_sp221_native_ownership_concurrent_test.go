package block_test

import (
	"errors"
	"fmt"
	"math/big"
	"runtime"
	"sort"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/multiversx/mx-chain-core-go/core"
	"github.com/multiversx/mx-chain-core-go/data"
	"github.com/multiversx/mx-chain-core-go/data/block"
	"github.com/multiversx/mx-chain-core-go/data/endProcess"
	"github.com/multiversx/mx-chain-core-go/hashing"
	"github.com/multiversx/mx-chain-core-go/hashing/blake2b"
	"github.com/multiversx/mx-chain-core-go/marshal"
	"github.com/stretchr/testify/require"

	"github.com/multiversx/mx-chain-go/common"
	"github.com/multiversx/mx-chain-go/dataRetriever/blockchain"
	"github.com/multiversx/mx-chain-go/process"
	processBlock "github.com/multiversx/mx-chain-go/process/block"
	"github.com/multiversx/mx-chain-go/process/mock"
	"github.com/multiversx/mx-chain-go/state"
	"github.com/multiversx/mx-chain-go/statusHandler"
	"github.com/multiversx/mx-chain-go/testscommon"
	statusMock "github.com/multiversx/mx-chain-go/testscommon/statusHandler"
	"github.com/multiversx/mx-chain-go/vm"
)

// SP2-21 DoD-02/-03/-04, Tracker-17, QA-1-4b/-4c: native state-owner lease
// and exclusion across the native callers of the installed block processor.
//
// Two goroutines stand for two native callers of the same installed block
// processor; each calls the exact production entry that the named caller
// calls (caller file:line on each case). Candidate 1 is the asynchronous
// executor's ProcessBlockProposal (process/asyncExecution/headersExecutor.go:334);
// while it holds the native busy state and has uncommitted writes on both
// real account stores, the second caller enters concurrently. The block
// processors, the chain handler (blockchain.NewBlockChain / NewMetaChain),
// the account stores and the process status handler are native; the
// classification owner and the finality import are the labelled recording
// doubles of qual_claude_sp221_t41_s5_5_busy_test.go. Consensus, sync and
// worker objects themselves are not constructed.
//
// R17 review of 2f5f5b5552 (F1-F4, B1-B3, C1/C8/C10/C11, stress): the state
// of both stores, both journals, the retained failure and every recording
// counter is captured in the window before and after the second caller,
// before any cleanup; the lease is shown held by candidate 1 after the
// second caller returned; every refusal is exact; the healthy overlaps reach
// their successful native outcome; every entry has an accepted control with
// its exact successful outcome; the stress run has a required count of
// owner entries per case.

var errQualClaudeNOWindowNotReached = errors.New("labelled: candidate 1 returned before its in-flight window")

// qualClaudeNOFailRollback is failTransactionRollback without testing.T, for
// use on candidate 1's goroutine: a mutation whose native revert fails.
func qualClaudeNOFailRollback(s *qualSP221BlockStore) error {
	if err := s.creditErr(qualSP221BlockMarker, 5); err != nil {
		return err
	}
	s.failNext = 1
	err := s.RevertToSnapshot(1)
	s.failNext = 0
	if !errors.Is(err, state.ErrSnapshotValueOutOfBounds) {
		return fmt.Errorf("labelled rollback failure not injected: %v", err)
	}
	if s.RollbackFailure() == nil {
		return errors.New("labelled rollback failure not recorded")
	}
	return nil
}

// qualClaudeNONode is a native processor over a native chain handler whose
// genesis is the committed state of both stores, so that every entry can be
// run to its successful native outcome. The headers pool is the labelled
// stub of the package tests, answering only the genesis header.
type qualClaudeNONode struct {
	*qualClaudeT41Node
	blocks         data.ChainHandler
	genesisHash    []byte
	marsh          marshal.Marshalizer
	hasher         hashing.Hasher
	scheduledRoots [][]byte
}

func qualClaudeNONewNode(t *testing.T, chain string, legacy bool) *qualClaudeNONode {
	t.Helper()
	return qualClaudeNONewNodeWithStatus(t, chain, legacy, statusHandler.NewProcessStatusHandler())
}

func qualClaudeNONewNodeWithStatus(t *testing.T, chain string, legacy bool, status common.ProcessStatusHandler) *qualClaudeNONode {
	return qualClaudeNONewNodeWithStatusAndImport(t, chain, legacy, status, nil)
}

func qualClaudeNONewNodeWithStatusAndImport(t *testing.T, chain string, legacy bool, status common.ProcessStatusHandler, finality process.DRWAFinalityImportHandler) *qualClaudeNONode {
	t.Helper()
	base := &qualClaudeT41Node{chain: chain, user: qualSP221NewBlockStore(t), peer: qualSP221NewBlockStore(t),
		status: status, stop: make(chan endProcess.ArgEndProcess, 1),
		owner: &qualClaudeT41Owner{}, imp: &qualClaudeT41Import{}}
	n := &qualClaudeNONode{qualClaudeT41Node: base}
	c, d, b, s := createMockComponentHolders()
	c.Hash = blake2b.NewBlake2b()
	c.ProcessStatusHandlerField = base.status
	n.marsh, n.hasher = c.IntMarsh, c.Hash

	zero := func() *big.Int { return big.NewInt(0) }
	var err error
	var genesis data.HeaderHandler
	switch {
	case chain == "meta" && legacy:
		n.blocks, err = blockchain.NewMetaChain(&statusMock.AppStatusHandlerStub{})
		genesis = &block.MetaBlock{RootHash: base.user.root, ValidatorStatsRootHash: base.peer.root,
			AccumulatedFees: zero(), DeveloperFees: zero(), AccumulatedFeesInEpoch: zero(), DevFeesInEpoch: zero()}
	case chain == "meta":
		n.blocks, err = blockchain.NewMetaChain(&statusMock.AppStatusHandlerStub{})
		genesis = &block.MetaBlockV3{}
	case legacy:
		n.blocks, err = blockchain.NewBlockChain(&statusMock.AppStatusHandlerStub{})
		genesis = &block.Header{RootHash: base.user.root, AccumulatedFees: zero(), DeveloperFees: zero()}
	default:
		n.blocks, err = blockchain.NewBlockChain(&statusMock.AppStatusHandlerStub{})
		genesis = &block.HeaderV3{}
	}
	require.NoError(t, err)

	selfHash, err := core.CalculateHash(n.marsh, n.hasher, genesis)
	require.NoError(t, err)
	if !legacy {
		executed := &block.BaseExecutionResult{HeaderHash: selfHash, RootHash: base.user.root}
		if chain == "meta" {
			genesis.(*block.MetaBlockV3).LastExecutionResult = &block.MetaExecutionResultInfo{ExecutionResult: &block.BaseMetaExecutionResult{
				BaseExecutionResult: executed, ValidatorStatsRootHash: base.peer.root, AccumulatedFeesInEpoch: zero(), DevFeesInEpoch: zero()}}
		} else {
			genesis.(*block.HeaderV3).LastExecutionResult = &block.ExecutionResultInfo{ExecutionResult: executed}
		}
	}
	n.genesisHash, err = core.CalculateHash(n.marsh, n.hasher, genesis)
	require.NoError(t, err)
	d.DataPool.Headers().(*mock.HeadersCacherStub).GetHeaderByHashCalled = func(hash []byte) (data.HeaderHandler, error) {
		if string(hash) == string(n.genesisHash) || string(hash) == string(selfHash) {
			return genesis, nil
		}
		return nil, errors.New("labelled headers pool: only the genesis header is held")
	}
	require.NoError(t, n.blocks.SetGenesisHeader(genesis))
	n.blocks.SetGenesisHeaderHash(n.genesisHash)
	if !legacy {
		executed := &block.BaseExecutionResult{HeaderHash: n.genesisHash, RootHash: base.user.root}
		var last data.BaseExecutionResultHandler = &block.ExecutionResult{BaseExecutionResult: executed, AccumulatedFees: zero(), DeveloperFees: zero()}
		if chain == "meta" {
			last = &block.MetaExecutionResult{ExecutionResult: &block.BaseMetaExecutionResult{BaseExecutionResult: executed,
				ValidatorStatsRootHash: base.peer.root, AccumulatedFeesInEpoch: zero(), DevFeesInEpoch: zero()},
				AccumulatedFees: zero(), DeveloperFees: zero()}
		}
		n.blocks.SetLastExecutionInfo(genesis, last)
	}
	require.NoError(t, n.blocks.SetCurrentBlockHeaderAndRootHash(genesis, base.user.root))
	n.blocks.SetCurrentBlockHeaderHash(n.genesisHash)
	d.BlockChain = n.blocks

	scheduled := &testscommon.ScheduledTxsExecutionStub{SetScheduledRootHashCalled: func(root []byte) {
		n.scheduledRoots = append(n.scheduledRoots, root)
	}}
	var reads atomic.Int64
	if chain == "meta" {
		args := createMockMetaArguments(c, d, b, s)
		args.AccountsDB[state.UserAccountsState], args.AccountsDB[state.PeerAccountsState] = base.user, base.peer
		args.DRWAClassification, args.DRWAFinalityImport = base.owner, base.imp
		if finality != nil {
			args.DRWAFinalityImport = finality
		}
		args.ScheduledTxsExecutionHandler = scheduled
		qualDRWAObserveStop(&args.ArgBaseProcessor, base.stop, &reads)
		base.processor, err = processBlock.NewMetaProcessor(args)
	} else {
		args := CreateMockArgumentsMultiShard(c, d, b, s)
		args.AccountsDB[state.UserAccountsState], args.AccountsDB[state.PeerAccountsState] = base.user, base.peer
		args.DRWAClassification, args.DRWAFinalityImport = base.owner, base.imp
		if finality != nil {
			args.DRWAFinalityImport = finality
		}
		args.ScheduledTxsExecutionHandler = scheduled
		qualDRWAObserveStop(&args.ArgBaseProcessor, base.stop, &reads)
		base.processor, err = processBlock.NewShardProcessor(args)
	}
	require.NoError(t, err)
	return n
}

// v3 is the V3 header the executor executes and the V3 consensus commits:
// nonce over the genesis, carrying the genesis execution result.
func (n *qualClaudeNONode) v3(nonce uint64) data.HeaderHandler {
	executed := &block.BaseExecutionResult{HeaderHash: n.genesisHash, RootHash: n.user.root}
	if n.chain == "meta" {
		return &block.MetaBlockV3{Nonce: nonce, Round: nonce, PrevHash: n.genesisHash, ChainID: []byte("chainID"),
			LastExecutionResult: &block.MetaExecutionResultInfo{ExecutionResult: &block.BaseMetaExecutionResult{
				BaseExecutionResult: executed, ValidatorStatsRootHash: n.peer.root,
				AccumulatedFeesInEpoch: big.NewInt(0), DevFeesInEpoch: big.NewInt(0)}}}
	}
	return &block.HeaderV3{Nonce: nonce, Round: nonce, PrevHash: n.genesisHash, ChainID: []byte("chainID"),
		LastExecutionResult: &block.ExecutionResultInfo{ExecutionResult: executed}}
}

// v3Initial is the empty V3 header the V3 proposer starts from.
func (n *qualClaudeNONode) v3Initial(nonce uint64) data.HeaderHandler {
	if n.chain == "meta" {
		return &block.MetaBlockV3{Nonce: nonce, Round: nonce, PrevHash: n.genesisHash, ChainID: []byte("chainID")}
	}
	return &block.HeaderV3{Nonce: nonce, Round: nonce, PrevHash: n.genesisHash, ChainID: []byte("chainID")}
}

// legacy is the pre-V3 header the legacy callers pass. The metachain header
// carries no validator statistics root: the labelled validator statistics
// double of the package tests computes an empty one.
func (n *qualClaudeNONode) legacy(nonce uint64) data.HeaderHandler {
	if n.chain == "meta" {
		return &block.MetaBlock{Nonce: nonce, Round: nonce, PrevHash: n.genesisHash, ChainID: []byte("chainID"), RootHash: n.user.root,
			AccumulatedFees: big.NewInt(0), DeveloperFees: big.NewInt(0), AccumulatedFeesInEpoch: big.NewInt(0), DevFeesInEpoch: big.NewInt(0)}
	}
	return &block.Header{Nonce: nonce, Round: nonce, PrevHash: n.genesisHash, ChainID: []byte("chainID"), RootHash: n.user.root,
		AccumulatedFees: big.NewInt(0), DeveloperFees: big.NewInt(0)}
}

// scheduled carries scheduled support on a shard; the upstream metachain
// header has none.
func (n *qualClaudeNONode) scheduled(nonce uint64) data.HeaderHandler {
	if n.chain == "meta" {
		return n.legacy(nonce)
	}
	return &block.HeaderV2{Header: n.legacy(nonce).(*block.Header)}
}

func (n *qualClaudeNONode) hash(t *testing.T, header data.HeaderHandler) []byte {
	t.Helper()
	hash, err := core.CalculateHash(n.marsh, n.hasher, header)
	require.NoError(t, err)
	return hash
}

// qualClaudeNOState is everything the second caller could have changed.
type qualClaudeNOState struct {
	userRoot, peerRoot     []byte
	journals               qualClaudeT41Journals
	userMarker, peerMarker int64
	failure                error
	ownerBegins            int
	ownerCommits           int
	importBegins           int
	importPrepares         int
	importEnds             []bool
}

func (n *qualClaudeT41Node) state(t *testing.T) qualClaudeNOState {
	t.Helper()
	st := qualClaudeNOState{journals: n.journals(), failure: n.user.RollbackFailure(),
		ownerBegins: n.owner.begins, ownerCommits: n.owner.commits,
		importBegins: n.imp.begins, importPrepares: n.imp.prepares, importEnds: append([]bool(nil), n.imp.ends...)}
	var err error
	st.userRoot, err = n.user.RootHash()
	require.NoError(t, err)
	st.peerRoot, err = n.peer.RootHash()
	require.NoError(t, err)
	st.userMarker = n.user.balance(t, qualSP221BlockMarker)
	st.peerMarker = n.peer.balance(t, qualSP221BlockMarker)
	return st
}

// requireCommitted: no journal entry, no retained failure, no marker, and
// both stores exactly at their committed root.
func (n *qualClaudeT41Node) requireCommitted(t *testing.T) {
	t.Helper()
	for name, store := range map[string]*qualSP221BlockStore{"user": n.user, "peer": n.peer} {
		require.Zero(t, store.JournalLen(), name)
		require.NoError(t, store.RollbackFailure(), name)
		root, err := store.RootHash()
		require.NoError(t, err)
		require.Equal(t, store.root, root, "%s: the committed root", name)
		require.Zero(t, store.balance(t, qualSP221BlockMarker), name)
		require.EqualValues(t, 10, store.balance(t, qualSP221BlockHolder), name)
	}
}

// requireIdle: the entry released the lease and stopped nothing.
func (n *qualClaudeT41Node) requireIdle(t *testing.T) {
	t.Helper()
	require.True(t, n.status.TrySetBusy("labelled probe"), "the native busy state is free")
	n.status.SetIdle()
	qualDRWAAssertStop(t, n.stop, false)
}

// qualClaudeNOResult is everything an entry returns.
type qualClaudeNOResult struct {
	err       error
	proposal  data.BaseExecutionResultHandler
	hdr       data.HeaderHandler
	body      data.BodyHandler
	committed data.HeaderHandler
}

type qualClaudeNOWindow struct {
	result        qualClaudeNOResult
	before, after qualClaudeNOState
	// leaseHeld: after the second caller returned, the native busy state is
	// still taken, and the only other holder is candidate 1.
	leaseHeld bool
}

// concurrent runs candidate 1 on its own goroutine through the installed
// processor and, while it is in flight, the conflicting caller on a second
// goroutine. The full state is read before the second caller starts and
// after it has returned, while candidate 1 still holds its window and
// before any cleanup.
func (n *qualClaudeNONode) concurrent(t *testing.T, failing bool, conflict func() qualClaudeNOResult) qualClaudeNOWindow {
	t.Helper()
	release := make(chan struct{})
	setup := make(chan error, 1)
	n.owner.inFlight = func() error {
		if n.status.TrySetBusy("labelled probe") {
			n.status.SetIdle()
			setup <- errors.New("candidate 1 does not hold the native busy state")
			return errQualClaudeT41Candidate1Stopped
		}
		for _, s := range []*qualSP221BlockStore{n.user, n.peer} {
			if err := s.creditErr(qualSP221BlockMarker, 5); err != nil {
				setup <- err
				return errQualClaudeT41Candidate1Stopped
			}
		}
		if failing {
			if err := qualClaudeNOFailRollback(n.user); err != nil {
				setup <- err
				return errQualClaudeT41Candidate1Stopped
			}
		}
		setup <- nil
		<-release
		return errQualClaudeT41Candidate1Stopped
	}
	candidate1 := make(chan error, 1)
	go func() {
		_, err := n.processor.ProcessBlockProposal(n.v3(1), []byte("candidate 1"), &block.Body{})
		candidate1 <- err
	}()

	var w qualClaudeNOWindow
	select {
	case err := <-setup:
		require.NoError(t, err)
	case err := <-candidate1:
		require.NoError(t, errors.Join(errQualClaudeNOWindowNotReached, err))
	}
	w.before = n.state(t)

	second := make(chan qualClaudeNOResult, 1)
	go func() { second <- conflict() }()
	select {
	case w.result = <-second:
	case <-time.After(time.Minute):
		close(release)
		require.FailNow(t, "the second caller did not return while candidate 1 was in flight")
	}
	w.after = n.state(t)
	w.leaseHeld = !n.status.TrySetBusy("labelled probe")
	if !w.leaseHeld {
		n.status.SetIdle()
	}

	close(release)
	err := <-candidate1
	require.Same(t, errQualClaudeT41Candidate1Stopped, err, "candidate 1's original error is returned unchanged")
	n.requireIdleAfterCandidate(t)
	return w
}

func (n *qualClaudeT41Node) requireIdleAfterCandidate(t *testing.T) {
	t.Helper()
	require.True(t, n.status.TrySetBusy("labelled probe"), "candidate 1 released the native busy state")
	n.status.SetIdle()
}

// qualClaudeNOExpectedContained is the exact error of a non-owner entry that
// finds the retained failure while candidate 1 holds the lease
// (baseProcess.go drwaEntryExecutionError and accountsRollbackFailure).
func qualClaudeNOExpectedContained(failure error) error {
	return errors.Join(process.ErrBlockProcessorBusy,
		fmt.Errorf("%w: %w", vm.ErrDRWAExecution, errors.Join(fmt.Errorf("account store %d: %w", int(state.UserAccountsState), failure))))
}

type qualClaudeNOEntry struct {
	census string
	caller string
	// refusedHealthy: the entry is refused busy when candidate 1 is healthy.
	// A false entry overlaps as upstream permits and reaches its outcome.
	refusedHealthy bool
	// leaseFirst: the entry takes the lease before reading the rollback
	// status, so its refusal is the plain busy error.
	leaseFirst bool
	call       func(n *qualClaudeNONode) qualClaudeNOResult
	// overlap: the exact successful native outcome of a healthy overlap.
	overlap func(t *testing.T, n *qualClaudeNONode, r qualClaudeNOResult)
	// silent: the entry returns no error (RevertCurrentBlock); its refusal
	// is the unchanged window state, and its accepted control shows the
	// revert it would otherwise have made.
	silent bool
	// accept: the paired accepted control, on a fresh node with no
	// candidate in flight, with the exact successful native outcome.
	accept func(t *testing.T, chain string)
}

func qualClaudeNOHaveTime() time.Duration { return time.Second }
func qualClaudeNONoTime() bool            { return false }

func qualClaudeNOEntries(chain string) []qualClaudeNOEntry {
	entries := []qualClaudeNOEntry{
		{census: "C1", caller: "process/asyncExecution/headersExecutor.go:334", refusedHealthy: true,
			call: func(n *qualClaudeNONode) qualClaudeNOResult {
				r, err := n.processor.ProcessBlockProposal(n.v3(1), []byte("candidate 2"), &block.Body{})
				return qualClaudeNOResult{err: err, proposal: r}
			},
			accept: func(t *testing.T, chain string) {
				n := qualClaudeNONewNode(t, chain, false)
				r, err := n.processor.ProcessBlockProposal(n.v3(1), []byte("accepted candidate"), &block.Body{})
				require.NoError(t, err)
				require.NotNil(t, r)
				require.Equal(t, n.user.root, r.GetRootHash(), "the prepared execution result is the committed root (empty body)")
				require.Equal(t, 1, n.owner.begins)
				require.Equal(t, 1, n.imp.begins, "the import phase began")
				require.Zero(t, n.owner.commits)
				require.Empty(t, n.imp.ends)
				n.requireCommitted(t)
				n.requireIdle(t)
			}},
		{census: "C2", caller: "process/asyncExecution/headersExecutor.go:377", refusedHealthy: true, leaseFirst: true,
			call: func(n *qualClaudeNONode) qualClaudeNOResult {
				return qualClaudeNOResult{err: n.processor.CommitBlockProposalState(n.v3(1), []byte("candidate 2"))}
			},
			accept: func(t *testing.T, chain string) {
				n := qualClaudeT41NewNode(t, chain)
				n.acceptedCommit(t, n.owner, n.imp)
				prepares := 1
				if chain == "meta" {
					prepares = 0
				}
				require.Equal(t, prepares, n.imp.prepares, "registration application commit prepared on the shard only")
				require.Equal(t, []bool{true}, n.imp.ends)
				require.Zero(t, n.owner.begins)
				require.Zero(t, n.imp.begins)
				n.requireIdle(t)
			}},
		{census: "C3", caller: "process/asyncExecution/headersExecutor.go:430", refusedHealthy: true, leaseFirst: true,
			call: func(n *qualClaudeNONode) qualClaudeNOResult {
				return qualClaudeNOResult{err: n.processor.RevertBlockProposalState()}
			},
			accept: func(t *testing.T, chain string) {
				n := qualClaudeT41NewNode(t, chain)
				n.user.credit(t, qualSP221BlockMarker, 5)
				n.peer.credit(t, qualSP221BlockMarker, 5)
				require.NoError(t, n.processor.RevertBlockProposalState())
				require.Equal(t, []bool{false}, n.imp.ends, "the import was ended uncommitted")
				require.Zero(t, n.owner.commits)
				n.requireCommitted(t)
				n.requireIdle(t)
			}},
		{census: "C5", caller: "consensus/spos/bls/v2/subroundEndRound.go:321; process/sync/baseSync.go:1491 (V3)",
			call: func(n *qualClaudeNONode) qualClaudeNOResult {
				h := n.v3(1)
				return qualClaudeNOResult{err: n.processor.CommitBlock(h, &block.Body{}), committed: h}
			},
			overlap: func(t *testing.T, n *qualClaudeNONode, r qualClaudeNOResult) {
				require.Equal(t, n.hash(t, r.committed), n.blocks.GetCurrentBlockHeaderHash(), "the V3 header is committed on the chain")
			},
			accept: func(t *testing.T, chain string) {
				n := qualClaudeNONewNode(t, chain, false)
				h := n.v3(1)
				require.NoError(t, n.processor.CommitBlock(h, &block.Body{}))
				require.Equal(t, n.hash(t, h), n.blocks.GetCurrentBlockHeaderHash(), "the V3 header is committed on the chain")
				require.Zero(t, n.owner.begins)
				require.Zero(t, n.owner.commits, "a V3 header commit commits no execution")
				require.Empty(t, n.imp.ends)
				n.requireCommitted(t)
				n.requireIdle(t)
			}},
		{census: "C6", caller: "consensus/spos/bls/v2/subroundBlock.go:362",
			call: func(n *qualClaudeNONode) qualClaudeNOResult {
				h, b, err := n.processor.CreateBlockProposal(n.v3Initial(1), qualClaudeNONoTime)
				return qualClaudeNOResult{err: err, hdr: h, body: b}
			},
			overlap: func(t *testing.T, n *qualClaudeNONode, r qualClaudeNOResult) {
				require.NotNil(t, r.hdr)
				require.True(t, r.hdr.IsHeaderV3())
				require.EqualValues(t, 1, r.hdr.GetNonce())
				body, ok := r.body.(*block.Body)
				require.True(t, ok, "the proposal body is created")
				require.Empty(t, body.MiniBlocks, "no transaction in the pools")
			},
			accept: func(t *testing.T, chain string) {
				n := qualClaudeNONewNode(t, chain, false)
				initial := n.v3Initial(1)
				h, b, err := n.processor.CreateBlockProposal(initial, qualClaudeNONoTime)
				require.NoError(t, err)
				require.True(t, h == initial, "the proposer's header is completed in place")
				body, ok := b.(*block.Body)
				require.True(t, ok)
				require.Empty(t, body.MiniBlocks, "no transaction in the pools")
				require.Equal(t, n.genesisHash, h.GetPrevHash())
				require.Zero(t, n.owner.begins, "a V3 proposal begins no execution")
				require.Zero(t, n.imp.begins)
				n.requireCommitted(t)
				n.requireIdle(t)
			}},
		{census: "C7", caller: "consensus/spos/bls/v1/subroundBlock.go:637; v2/subroundBlock.go:1053; process/sync/baseSync.go:1389", refusedHealthy: true,
			call: func(n *qualClaudeNONode) qualClaudeNOResult {
				return qualClaudeNOResult{err: n.processor.ProcessBlock(n.legacy(1), &block.Body{}, qualClaudeNOHaveTime)}
			},
			accept: func(t *testing.T, chain string) {
				n := qualClaudeNONewNode(t, chain, true)
				require.NoError(t, n.processor.ProcessBlock(n.legacy(1), &block.Body{}, qualClaudeNOHaveTime))
				require.Equal(t, 1, n.owner.begins, "the legacy execution began")
				require.Zero(t, n.imp.begins)
				require.Zero(t, n.owner.commits)
				require.Equal(t, n.genesisHash, n.blocks.GetCurrentBlockHeaderHash(), "processing commits nothing")
				n.requireCommitted(t)
				n.requireIdle(t)
			}},
		{census: "C8", caller: "consensus/spos/bls/v1/subroundBlock.go:187; v2/subroundBlock.go:365", refusedHealthy: true,
			call: func(n *qualClaudeNONode) qualClaudeNOResult {
				h, b, err := n.processor.CreateBlock(n.legacy(1), qualClaudeNONoTime)
				return qualClaudeNOResult{err: err, hdr: h, body: b}
			},
			accept: func(t *testing.T, chain string) {
				n := qualClaudeNONewNode(t, chain, true)
				initial := n.legacy(1)
				h, b, err := n.processor.CreateBlock(initial, qualClaudeNONoTime)
				require.NoError(t, err)
				require.NotNil(t, h)
				require.EqualValues(t, 1, h.GetNonce())
				require.NotNil(t, b)
				begins := 0
				if chain == "meta" {
					begins = 1 // metablock.go CreateBlock begins the DRWA execution; the shard's does not
				}
				require.Equal(t, begins, n.owner.begins)
				require.Zero(t, n.imp.begins)
				require.Zero(t, n.owner.commits)
				require.Equal(t, n.genesisHash, n.blocks.GetCurrentBlockHeaderHash(), "creating commits nothing")
				n.requireCommitted(t)
				n.requireIdle(t)
			}},
		{census: "C4/C9", caller: "consensus/spos/bls/v1/subroundEndRound.go:375,688; v2/subroundEndRound.go:321; process/sync/baseSync.go:1409 (legacy)", refusedHealthy: true,
			call: func(n *qualClaudeNONode) qualClaudeNOResult {
				h := n.legacy(1)
				return qualClaudeNOResult{err: n.processor.CommitBlock(h, &block.Body{}), committed: h}
			},
			accept: func(t *testing.T, chain string) {
				n := qualClaudeNONewNode(t, chain, true)
				h := n.legacy(1)
				require.NoError(t, n.processor.ProcessBlock(h, &block.Body{}, qualClaudeNOHaveTime))
				require.NoError(t, n.processor.CommitBlock(h, &block.Body{}))
				require.Equal(t, n.hash(t, h), n.blocks.GetCurrentBlockHeaderHash(), "the legacy block is committed on the chain")
				require.Equal(t, 1, n.owner.begins)
				require.Equal(t, 1, n.owner.commits, "the installed owner saw the commit")
				require.Empty(t, n.imp.ends)
				n.requireCommitted(t)
				n.requireIdle(t)
			}},
		{census: "C11", caller: "consensus/spos/worker.go:937", silent: true, refusedHealthy: true, leaseFirst: true,
			call: func(n *qualClaudeNONode) qualClaudeNOResult {
				n.processor.RevertCurrentBlock()
				return qualClaudeNOResult{}
			},
			accept: func(t *testing.T, chain string) {
				n := qualClaudeT41NewNode(t, chain)
				n.user.credit(t, qualSP221BlockMarker, 5)
				n.peer.credit(t, qualSP221BlockMarker, 5)
				require.NotZero(t, n.user.JournalLen())
				n.processor.RevertCurrentBlock()
				require.Equal(t, []bool{false}, n.imp.ends, "the import was ended uncommitted")
				n.requireCommitted(t)
				n.requireIdle(t)
			}},
	}
	scheduled := qualClaudeNOEntry{census: "C10", caller: "consensus/spos/scheduledProcessor.go:226; process/sync/baseSync.go:1399",
		call: func(n *qualClaudeNONode) qualClaudeNOResult {
			return qualClaudeNOResult{err: n.processor.ProcessScheduledBlock(n.scheduled(1), &block.Body{}, qualClaudeNOHaveTime)}
		},
		overlap: func(t *testing.T, n *qualClaudeNONode, r qualClaudeNOResult) {
			require.Empty(t, n.scheduledRoots, "the metachain header has no scheduled support: nothing is executed")
		},
		accept: func(t *testing.T, chain string) {
			n := qualClaudeNONewNode(t, chain, true)
			require.NoError(t, n.processor.ProcessScheduledBlock(n.scheduled(1), &block.Body{}, qualClaudeNOHaveTime))
			if chain == "meta" {
				require.Empty(t, n.scheduledRoots, "no scheduled support: an exact no-op")
			} else {
				require.Equal(t, [][]byte{n.user.root}, n.scheduledRoots, "the scheduled root is the executed (committed) root")
			}
			require.Zero(t, n.owner.begins)
			require.Zero(t, n.owner.commits)
			n.requireCommitted(t)
			n.requireIdle(t)
		}}
	// The upstream metachain header has no scheduled support: the healthy
	// metachain entry returns before the lease and changes nothing.
	scheduled.refusedHealthy = chain != "meta"
	return append(entries, scheduled)
}

// qualClaudeNOProcessor is qualClaudeT41Processor for any installed owner.
func qualClaudeNOProcessor(t *testing.T, chain string, user, peer *qualSP221BlockStore, status common.ProcessStatusHandler,
	owner process.DRWAClassificationHandler, imp process.DRWAFinalityImportHandler, stop chan endProcess.ArgEndProcess) process.BlockProcessor {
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

func TestQualClaudeSP221NativeOwnershipConcurrentCallers(t *testing.T) {
	for _, chain := range qualClaudeT41Chains {
		for _, entry := range qualClaudeNOEntries(chain) {
			for _, failing := range []bool{false, true} {
				name := fmt.Sprintf("%s/%s/failing=%v", chain, entry.census, failing)
				entry, failing := entry, failing
				t.Run(name, func(t *testing.T) {
					n := qualClaudeNONewNode(t, chain, false)
					w := n.concurrent(t, failing, func() qualClaudeNOResult { return entry.call(n) })
					t.Logf("%s caller %s: second caller result %v", entry.census, entry.caller, w.result.err)

					// In the window, before any cleanup: candidate 1 still holds
					// the lease, and nothing the second caller could change has
					// changed.
					require.True(t, w.leaseHeld, "candidate 1 still holds the native lease after the second caller returned")
					require.Equal(t, w.before, w.after, "both roots, both journals, the markers, the failure and every counter are unchanged")
					require.True(t, w.before.failure == w.after.failure, "the identical pending failure is retained")
					for name, root := range map[string][]byte{"user": w.after.userRoot, "peer": w.after.peerRoot} {
						require.NotEqual(t, map[string][]byte{"user": n.user.root, "peer": n.peer.root}[name], root,
							"%s: the window holds candidate 1's uncommitted state", name)
					}
					require.NotZero(t, w.after.journals.user)
					require.NotZero(t, w.after.journals.peer)
					userMarker := 5
					if failing {
						userMarker = 10 // plus the mutation whose labelled revert failed
					}
					require.EqualValues(t, userMarker, w.after.userMarker)
					require.EqualValues(t, 5, w.after.peerMarker)
					require.Equal(t, 1, w.after.ownerBegins, "only candidate 1 began a DRWA execution")
					require.Zero(t, w.after.ownerCommits, "the installed owner saw no commit")
					require.Zero(t, w.after.importBegins, "no import phase began (candidate 1 stops before its own)")
					require.Zero(t, w.after.importPrepares, "no registration application commit was prepared")
					require.Empty(t, w.after.importEnds, "the installed import was not ended")
					if failing {
						require.EqualError(t, w.after.failure, fmt.Sprintf("%v: %v", state.ErrRollbackFailed, state.ErrSnapshotValueOutOfBounds))
						require.ErrorIs(t, w.after.failure, state.ErrRollbackFailed)
						require.ErrorIs(t, w.after.failure, state.ErrSnapshotValueOutOfBounds, "the original rollback error is retained")
					} else {
						require.NoError(t, w.after.failure)
					}

					switch {
					case entry.silent:
						// RevertCurrentBlock returns nothing; it was refused:
						// candidate 1's journals and marker are still there
						// (asserted above) and its accepted control below shows
						// the revert it makes when it holds the lease.
						require.NoError(t, w.result.err)
					case failing && !entry.leaseFirst:
						// The entry reads the pending failure and may contain it
						// only under the lease, which candidate 1 holds.
						require.EqualError(t, w.result.err, qualClaudeNOExpectedContained(w.after.failure).Error())
						parts := w.result.err.(interface{ Unwrap() []error }).Unwrap()
						require.Len(t, parts, 2)
						require.True(t, parts[0] == process.ErrBlockProcessorBusy, "first: the exact busy refusal")
						require.ErrorIs(t, parts[1], vm.ErrDRWAExecution)
						require.ErrorIs(t, parts[1], w.after.failure, "second: the identical retained failure")
					case entry.refusedHealthy || failing:
						require.True(t, w.result.err == process.ErrBlockProcessorBusy, "the exact native refusal, got %v", w.result.err)
					default:
						require.NoError(t, w.result.err, "upstream lets this entry overlap with execution while healthy")
						entry.overlap(t, n, w.result)
					}
					if w.result.err != nil {
						require.Nil(t, w.result.proposal, "a refused proposal returns no execution result")
						require.Nil(t, w.result.hdr, "a refused creation returns no header")
						require.Nil(t, w.result.body, "a refused creation returns no body")
					}

					// Cleanup only after the window assertions: candidate 1's
					// uncommitted writes are reverted natively (the executor's
					// own revert, headersExecutor.go:430, stands here).
					n.requireNoPartialCommit(t)
					require.NoError(t, n.user.RollbackFailure())
				})
			}
		}
	}
}

// Paired accepted controls: with no candidate in flight, each entry passes
// the native exclusion and reaches its exact successful native outcome.
func TestQualClaudeSP221NativeOwnershipAcceptedControls(t *testing.T) {
	for _, chain := range qualClaudeT41Chains {
		for _, entry := range qualClaudeNOEntries(chain) {
			entry, chain := entry, chain
			t.Run(chain+"/"+entry.census, func(t *testing.T) { entry.accept(t, chain) })
		}
	}
}

// qualClaudeNOStressOwner keeps an unsynchronised record: the race detector
// reports a data race on it if two callers ever run inside the installed
// owner together, i.e. if the native lease failed to serialise them.
type qualClaudeNOStressOwner struct {
	begins, commits int
	dirty           *atomic.Int64
	stores          []*qualSP221BlockStore
	// window, when set, runs inside the lease while candidate 1's
	// uncommitted writes are on both stores (overlapped mode).
	window func()
}

// BeginExecution is the labelled in-flight candidate: under the lease it
// writes to both real stores, yields (or runs the overlapped window), and
// reverts its own writes natively before it stops. Any entry admitted inside
// that window would see or persist the marker.
func (o *qualClaudeNOStressOwner) BeginExecution() error {
	o.begins++
	for _, s := range o.stores {
		if s.JournalLen() != 0 {
			o.dirty.Add(1)
		}
		if err := s.creditErr(qualSP221BlockMarker, 5); err != nil {
			return err
		}
	}
	if o.window != nil {
		o.window()
	} else {
		runtime.Gosched()
		time.Sleep(10 * time.Microsecond)
	}
	for _, s := range o.stores {
		if err := s.AccountsDB.RevertToSnapshot(0); err != nil {
			return err
		}
	}
	return errQualClaudeT41Candidate1Stopped
}
func (o *qualClaudeNOStressOwner) Committed() error     { o.commits++; return nil }
func (o *qualClaudeNOStressOwner) IsInterfaceNil() bool { return o == nil }

func qualClaudeNOStressNode(t *testing.T, chain string) (*qualClaudeNONode, *qualClaudeNOStressOwner) {
	t.Helper()
	user, peer := qualSP221NewBlockStore(t), qualSP221NewBlockStore(t)
	owner := &qualClaudeNOStressOwner{dirty: &atomic.Int64{}, stores: []*qualSP221BlockStore{user, peer}}
	imp := &qualClaudeT41Import{}
	status := statusHandler.NewProcessStatusHandler()
	stop := make(chan endProcess.ArgEndProcess, 1)
	base := &qualClaudeT41Node{chain: chain, user: user, peer: peer, status: status, stop: stop, owner: &qualClaudeT41Owner{}, imp: imp}
	base.processor = qualClaudeNOProcessor(t, chain, user, peer, status, owner, imp, stop)
	return &qualClaudeNONode{qualClaudeT41Node: base}, owner
}

func (n *qualClaudeNONode) requireStressEnd(t *testing.T, owner *qualClaudeNOStressOwner) {
	t.Helper()
	require.Zero(t, owner.dirty.Load(), "no in-flight candidate ever saw another caller's partial state")
	for name, s := range map[string]*qualSP221BlockStore{"user": n.user, "peer": n.peer} {
		require.NoError(t, s.RollbackFailure(), name)
		require.Zero(t, s.JournalLen(), name)
		require.Zero(t, s.balance(t, qualSP221BlockMarker), "%s: no partial state was committed", name)
		require.EqualValues(t, 10, s.balance(t, qualSP221BlockHolder), name)
		root, err := s.RootHash()
		require.NoError(t, err)
		require.Equal(t, s.root, root, "%s: both stores end exactly at the committed root", name)
	}
	n.requireIdle(t)
}

// qualClaudeNOOutcome is one classified result of a second-caller call in
// the free-running stress: its exact error and the effect it had on the
// recording counters (only the second caller writes them: candidate 1 stops
// in BeginExecution, before its import and before any commit).
type qualClaudeNOOutcome struct {
	err      string
	ends     string
	commits  int
	prepares int
}

const (
	qualClaudeNOBusy    = "block processor is busy"
	qualClaudeNOStopped = "labelled: candidate 1 stops after its in-flight window"
)

// qualClaudeNOStressOutcomes is the exact set of outcomes each second caller
// may have in the free-running stress: refused busy, or admitted (the lease
// was free) with its exact native effect.
func qualClaudeNOStressOutcomes(chain, census string) map[qualClaudeNOOutcome]bool {
	busy := qualClaudeNOOutcome{err: qualClaudeNOBusy, ends: "[]"}
	stopped := qualClaudeNOOutcome{err: qualClaudeNOStopped, ends: "[]"}
	switch census {
	case "C1":
		return map[qualClaudeNOOutcome]bool{busy: true, stopped: true}
	case "C7":
		if chain == "meta" {
			// the legacy metachain ProcessBlock reverts on its own failure,
			// ending the import uncommitted; the shard's begins before its revert
			return map[qualClaudeNOOutcome]bool{busy: true, {err: qualClaudeNOStopped, ends: "[false]"}: true}
		}
		return map[qualClaudeNOOutcome]bool{busy: true, stopped: true}
	case "C8":
		if chain == "meta" {
			return map[qualClaudeNOOutcome]bool{busy: true, stopped: true} // metablock.go CreateBlock begins the execution
		}
		return map[qualClaudeNOOutcome]bool{busy: true, {err: "<nil>", ends: "[]"}: true}
	case "C4/C9":
		// The stress node keeps the package tests' hasher stub, whose header
		// hash is empty: the admitted legacy commit commits both (unchanged)
		// stores, the owner sees Committed, the empty hash is then refused
		// (common.ErrInvalidHeaderHash) and the deferred revert ends the import
		// uncommitted. The roots are asserted at the end.
		return map[qualClaudeNOOutcome]bool{busy: true, {err: "invalid header hash", ends: "[false]", commits: 1}: true}
	case "C10":
		return map[qualClaudeNOOutcome]bool{busy: true, {err: "<nil>", ends: "[]"}: true}
	case "C2":
		prepares := 1
		if chain == "meta" {
			prepares = 0
		}
		return map[qualClaudeNOOutcome]bool{busy: true, {err: "<nil>", ends: "[true]", commits: 1, prepares: prepares}: true}
	case "C3":
		return map[qualClaudeNOOutcome]bool{busy: true, {err: "<nil>", ends: "[false]"}: true}
	case "C11":
		// silent: refused leaves no effect; admitted ends the import uncommitted
		return map[qualClaudeNOOutcome]bool{{err: "<nil>", ends: "[]"}: true, {err: "<nil>", ends: "[false]"}: true}
	}
	return nil
}

func qualClaudeNOCount(counts map[string]int) string {
	keys := make([]string, 0, len(counts))
	for k := range counts {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	out := ""
	for _, k := range keys {
		out += fmt.Sprintf("[%s]=%d ", k, counts[k])
	}
	return out
}

// Free-running: two native callers race on one installed processor until the
// executor has entered the installed owner exactly rounds times and the
// second caller has made at least rounds calls. Every in-flight candidate
// starts from an empty journal (no partial state of another caller), the
// lease holder always reverts its own writes, and both stores end exactly at
// the committed root.
func TestQualClaudeSP221NativeOwnershipConcurrentCallersStress(t *testing.T) {
	const rounds = 200
	for _, chain := range qualClaudeT41Chains {
		for _, entry := range qualClaudeNOEntries(chain) {
			if !entry.refusedHealthy {
				continue
			}
			entry := entry
			t.Run(chain+"/"+entry.census, func(t *testing.T) {
				n, owner := qualClaudeNOStressNode(t, chain)
				deadline := time.Now().Add(2 * time.Minute)
				var candidateEntered, secondCalls, secondBusy, secondEntered atomic.Int64
				candidateOther := map[string]int{}
				outcomes := map[qualClaudeNOOutcome]int{}
				done := make(chan struct{})
				var wg sync.WaitGroup
				wg.Add(2)
				go func() {
					defer wg.Done()
					defer close(done)
					for candidateEntered.Load() < rounds && time.Now().Before(deadline) {
						_, err := n.processor.ProcessBlockProposal(n.v3(1), []byte("candidate 1"), &block.Body{})
						switch {
						case err == errQualClaudeT41Candidate1Stopped:
							candidateEntered.Add(1)
						case err == process.ErrBlockProcessorBusy:
							candidateOther[qualClaudeNOBusy]++
						default:
							candidateOther["unexpected: "+fmt.Sprint(err)]++
						}
					}
				}()
				go func() {
					defer wg.Done()
					for time.Now().Before(deadline) {
						select {
						case <-done:
							if secondCalls.Load() >= rounds {
								return
							}
						default:
						}
						// The second caller is the only writer of the import
						// record and of the owner's commit count, so it reads
						// them around its own call without a race.
						ends, commits, prepares := len(n.imp.ends), owner.commits, n.imp.prepares
						err := entry.call(n).err
						secondCalls.Add(1)
						o := qualClaudeNOOutcome{err: fmt.Sprint(err), ends: fmt.Sprint(n.imp.ends[ends:]),
							commits: owner.commits - commits, prepares: n.imp.prepares - prepares}
						switch {
						case err == process.ErrBlockProcessorBusy:
							secondBusy.Add(1)
						case err == errQualClaudeT41Candidate1Stopped:
							secondEntered.Add(1)
						case err != nil && (errors.Is(err, process.ErrBlockProcessorBusy) || errors.Is(err, errQualClaudeT41Candidate1Stopped)):
							o.err = "wrapped: " + o.err
						case err == nil:
							// Only a genuinely nil error can enter a success class.
						case errors.Is(err, common.ErrInvalidHeaderHash):
							// Require the native sentinel as well as the existing exact text.
							if o.err != common.ErrInvalidHeaderHash.Error() {
								o.err = "unexpected header hash error text: " + o.err
							}
						default:
							o.err = "unexpected error identity: " + o.err
						}
						outcomes[o]++
					}
				}()
				wg.Wait()
				t.Logf("%s %s: executor entered %d (other results %s), second caller calls %d, refused busy %d, entered owner %d, owner begins %d, outcomes %v",
					chain, entry.census, candidateEntered.Load(), qualClaudeNOCount(candidateOther), secondCalls.Load(), secondBusy.Load(),
					secondEntered.Load(), owner.begins, outcomes)

				require.EqualValues(t, rounds, candidateEntered.Load(), "the executor entered the installed owner in every round")
				for result := range candidateOther {
					require.Equal(t, qualClaudeNOBusy, result, "the executor is only ever refused with the exact busy error")
				}
				require.GreaterOrEqual(t, secondCalls.Load(), int64(rounds), "the second caller ran while the executor did")

				// Every second-caller outcome is classified exactly, and the
				// final counters equal the totals of the classified effects.
				allowed := qualClaudeNOStressOutcomes(chain, entry.census)
				var classified, commits, prepares, trueEnds, falseEnds int
				for o, count := range outcomes {
					require.True(t, allowed[o], "unclassified second-caller outcome %+v (x%d)", o, count)
					classified += count
					commits += count * o.commits
					prepares += count * o.prepares
					switch o.ends {
					case "[true]":
						trueEnds += count
					case "[false]":
						falseEnds += count
					}
				}
				require.EqualValues(t, secondCalls.Load(), classified, "every call is classified")
				require.EqualValues(t, secondBusy.Load(), outcomes[qualClaudeNOOutcome{err: qualClaudeNOBusy, ends: "[]"}])
				require.EqualValues(t, candidateEntered.Load()+secondEntered.Load(), owner.begins, "every owner entry is accounted for")
				require.Equal(t, commits, owner.commits, "owner commits equal the admitted commits")
				require.Equal(t, prepares, n.imp.prepares, "import prepares equal the admitted commits that prepare")
				require.Zero(t, n.imp.begins, "no import phase began: every owner entry stops in BeginExecution")
				require.Len(t, n.imp.ends, trueEnds+falseEnds, "import ends equal the admitted ends")
				var gotTrue int
				for _, committed := range n.imp.ends {
					if committed {
						gotTrue++
					}
				}
				require.Equal(t, trueEnds, gotTrue, "committed import ends")
				n.requireStressEnd(t, owner)
			})
		}
	}
}

// Overlapped: in every round the second caller runs exactly inside candidate
// 1's window (lease held, uncommitted writes on both stores). Every round is
// refused exactly and leaves both roots and journals unchanged.
func TestQualClaudeSP221NativeOwnershipOverlappedStress(t *testing.T) {
	const rounds = 100
	for _, chain := range qualClaudeT41Chains {
		for _, entry := range qualClaudeNOEntries(chain) {
			if !entry.refusedHealthy {
				continue
			}
			entry := entry
			t.Run(chain+"/"+entry.census, func(t *testing.T) {
				n, owner := qualClaudeNOStressNode(t, chain)
				inWindow, left, quit := make(chan struct{}), make(chan struct{}), make(chan struct{})
				owner.window = func() {
					inWindow <- struct{}{}
					<-left
				}
				type snapshot struct {
					user, peer                                                          []byte
					journals                                                            qualClaudeT41Journals
					ownerBegins, ownerCommits, importBegins, importPrepares, importEnds int
				}
				read := func() (snapshot, error) {
					user, err := n.user.RootHash()
					if err != nil {
						return snapshot{}, err
					}
					peer, err := n.peer.RootHash()
					return snapshot{user: user, peer: peer, journals: n.journals(),
						ownerBegins: owner.begins, ownerCommits: owner.commits,
						importBegins: n.imp.begins, importPrepares: n.imp.prepares, importEnds: len(n.imp.ends)}, err
				}
				var windows, refused, unchanged, dirtyWindows, exactCounterWindows int
				var readErr error
				var wg sync.WaitGroup
				wg.Add(1)
				go func() {
					defer wg.Done()
					for {
						select {
						case <-quit:
							return
						case <-inWindow:
						}
						windows++
						before, errBefore := read()
						r := entry.call(n)
						after, errAfter := read()
						if err := errors.Join(errBefore, errAfter); err != nil && readErr == nil {
							readErr = err
						}
						if before.journals.user != 0 && before.journals.peer != 0 {
							dirtyWindows++
						}
						if (entry.silent && r.err == nil) || r.err == process.ErrBlockProcessorBusy {
							refused++
						}
						if fmt.Sprint(before) == fmt.Sprint(after) {
							unchanged++
						}
						// Only BeginExecution has been entered in this window.
						if before.ownerBegins == windows && after.ownerBegins == windows &&
							before.ownerCommits == 0 && after.ownerCommits == 0 &&
							before.importBegins == 0 && after.importBegins == 0 &&
							before.importPrepares == 0 && after.importPrepares == 0 &&
							before.importEnds == 0 && after.importEnds == 0 {
							exactCounterWindows++
						}
						left <- struct{}{}
					}
				}()
				entered := 0
				for i := 0; i < rounds; i++ {
					_, err := n.processor.ProcessBlockProposal(n.v3(1), []byte("candidate 1"), &block.Body{})
					if err == errQualClaudeT41Candidate1Stopped {
						entered++
					}
				}
				close(quit)
				wg.Wait()
				t.Logf("%s %s: owner begins %d, windows %d, refused %d, unchanged %d", chain, entry.census, owner.begins, windows, refused, unchanged)

				require.NoError(t, readErr)
				require.Equal(t, rounds, entered, "the executor entered the installed owner in every round")
				require.Equal(t, rounds, owner.begins, "only the executor entered the installed owner")
				require.Equal(t, rounds, windows)
				require.Equal(t, rounds, dirtyWindows, "every window held uncommitted writes on both stores")
				require.Equal(t, rounds, refused, "every overlapped call was refused exactly")
				require.Equal(t, rounds, unchanged, "no overlapped call changed a root, journal or ownership counter")
				require.Equal(t, rounds, exactCounterWindows, "exact owner/import counters before and after every overlap")
				require.Zero(t, owner.commits, "neither caller committed")
				require.Zero(t, n.imp.begins, "neither caller began import")
				require.Zero(t, n.imp.prepares, "neither caller prepared import")
				require.Empty(t, n.imp.ends, "neither caller ended import")
				n.requireStressEnd(t, owner)
			})
		}
	}
}

// qualR38LegacyCommitBarrier delegates to the real native status handler.
// It waits only after the first legacy commit has acquired the native lease.
type qualR38LegacyCommitBarrier struct {
	common.ProcessStatusHandler
	admitted, resume chan struct{}
	first            sync.Once
}

func (b *qualR38LegacyCommitBarrier) TrySetBusy(reason string) bool {
	ok := b.ProcessStatusHandler.TrySetBusy(reason)
	if ok && (reason == "shardProcessor.CommitBlock" || reason == "metaProcessor.CommitBlock") {
		b.first.Do(func() {
			close(b.admitted)
			<-b.resume
		})
	}
	return ok
}

// A successful ordinary legacy block with the C4/C9 real-hasher fixture.
// All calls use normal valid empty native blocks; no protected transaction.
func TestQualR38SP221LegacyConcurrentCommitSucceeds(t *testing.T) {
	for _, chain := range qualClaudeT41Chains {
		t.Run(chain, func(t *testing.T) {
			barrier := &qualR38LegacyCommitBarrier{
				ProcessStatusHandler: statusHandler.NewProcessStatusHandler(),
				admitted:             make(chan struct{}), resume: make(chan struct{}),
			}
			n := qualClaudeNONewNodeWithStatus(t, chain, true, barrier)
			header := n.legacy(1)
			body := &block.Body{}
			require.NoError(t, n.processor.ProcessBlock(header, body, qualClaudeNOHaveTime))
			expectedHash := n.hash(t, header)
			require.NotEmpty(t, expectedHash)
			require.NotEqual(t, n.genesisHash, expectedHash)
			before := n.state(t)
			require.Equal(t, 1, before.ownerBegins)
			require.Zero(t, before.ownerCommits)
			require.Zero(t, before.importBegins)
			require.Zero(t, before.importPrepares)
			require.Empty(t, before.importEnds)
			var release sync.Once
			resume := func() { release.Do(func() { close(barrier.resume) }) }
			defer resume()
			result := make(chan error, 1)
			go func() { result <- n.processor.CommitBlock(header, body) }()
			select {
			case <-barrier.admitted:
			case err := <-result:
				require.FailNowf(t, "commit returned before admission", "%v", err)
			case <-time.After(time.Minute):
				require.FailNow(t, "legacy commit did not acquire native status")
			}

			for i := 0; i < 3; i++ {
				otherHeader := n.legacy(1)
				otherBody := &block.Body{}
				other := make(chan error, 1)
				go func() { other <- n.processor.CommitBlock(otherHeader, otherBody) }()
				select {
				case err := <-other:
					require.Same(t, process.ErrBlockProcessorBusy, err, "caller %d", i)
				case <-time.After(time.Minute):
					require.FailNow(t, "concurrent commit did not return")
				}
				require.Equal(t, before, n.state(t), "caller %d left both roots, journals and counters unchanged", i)
				require.Equal(t, n.genesisHash, n.blocks.GetCurrentBlockHeaderHash(), "no header yet published")
			}
			resume()
			select {
			case err := <-result:
				require.NoError(t, err, "the admitted legacy commit succeeds")
			case <-time.After(time.Minute):
				require.FailNow(t, "admitted commit did not finish")
			}
			require.Equal(t, expectedHash, n.blocks.GetCurrentBlockHeaderHash())
			require.EqualValues(t, 1, n.blocks.GetCurrentBlockHeader().GetNonce())
			require.Equal(t, before.userRoot, n.blocks.GetCurrentBlockRootHash())
			require.Equal(t, 1, n.owner.begins)
			require.Equal(t, 1, n.owner.commits)
			require.Zero(t, n.imp.begins)
			require.Zero(t, n.imp.prepares)
			require.Empty(t, n.imp.ends)
			n.requireCommitted(t)
			n.requireIdle(t)
		})
	}
}
