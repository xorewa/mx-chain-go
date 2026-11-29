package block_test

import (
	"errors"
	"math/big"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/multiversx/mx-chain-core-go/data"
	"github.com/multiversx/mx-chain-core-go/data/block"
	"github.com/multiversx/mx-chain-core-go/data/endProcess"
	"github.com/stretchr/testify/require"

	"github.com/multiversx/mx-chain-go/config"
	"github.com/multiversx/mx-chain-go/process/asyncExecution"
	"github.com/multiversx/mx-chain-go/process/asyncExecution/cache"
	"github.com/multiversx/mx-chain-go/state"
	"github.com/multiversx/mx-chain-go/testscommon"
	"github.com/multiversx/mx-chain-go/testscommon/integrationtests"
	"github.com/multiversx/mx-chain-go/testscommon/processMocks"
	"github.com/multiversx/mx-chain-go/vm"
)

// qualD26Executed is the REAL block processor behind the headers executor.
// Only the execution of the proposal is replaced: it stands for a block in
// which one per-transaction revert failed (a mutation applied, its revert
// failing in the real store) and which then produced a result. The commit and
// the cleanup the executor calls are the real processor's.
type qualD26Executed struct {
	qualSP221Finisher
	store     *qualSP221BlockStore
	executed  atomic.Int64
	mut       sync.Mutex
	commitErr []error
	revertErr []error
	// cleanupFails: the execution's own revert succeeds; the first commit is
	// failed by this stand-in, and the store's next revert - the one the
	// cleanup makes - fails.
	cleanupFails bool
	injected     atomic.Bool
}

var errQualD26Commit = errors.New("stand-in commit failure")

func (p *qualD26Executed) ProcessBlockProposal(header data.HeaderHandler, hash []byte, _ data.BodyHandler) (data.BaseExecutionResultHandler, error) {
	p.executed.Add(1)
	if err := p.store.creditErr(qualSP221BlockMarker, 5); err == nil && !p.cleanupFails {
		_ = p.store.AccountsDB.RevertToSnapshot(p.store.AccountsDB.JournalLen() + 1)
	}
	return &block.BaseExecutionResult{HeaderHash: hash, HeaderNonce: header.GetNonce()}, nil
}

func (p *qualD26Executed) CommitBlockProposalState(header data.HeaderHandler, hash []byte) error {
	var err error
	if p.cleanupFails && p.injected.CompareAndSwap(false, true) {
		p.store.failNext = 1
		err = errQualD26Commit
	} else {
		err = p.qualSP221Finisher.CommitBlockProposalState(header, hash)
	}
	p.mut.Lock()
	p.commitErr = append(p.commitErr, err)
	p.mut.Unlock()
	return err
}

func (p *qualD26Executed) RevertBlockProposalState() error {
	err := p.qualSP221Finisher.RevertBlockProposalState()
	p.mut.Lock()
	p.revertErr = append(p.revertErr, err)
	p.mut.Unlock()
	return err
}

func (s *qualSP221BlockStore) creditErr(address []byte, value int64) error {
	account, err := s.AccountsDB.LoadAccount(address)
	if err != nil {
		return err
	}
	if err = account.(state.UserAccountHandler).AddToBalance(big.NewInt(value)); err != nil {
		return err
	}
	return s.AccountsDB.SaveAccount(account)
}

// Owner decision entry 82 point 1, shown where the three files act: the real
// headers executor over the real block processor, on a shard and on the
// metachain, executing a block during which a revert failed in the real store.
//
//   - ordinary node (stores never given the rollback status): upstream's
//     behaviour. Nothing refuses the commit of the proposal: it succeeds and
//     the block's state is committed, the mutation whose revert failed
//     included; no cleanup is called; the executor goes on executing; no
//     stop is requested; the store keeps no status.
//   - enforcing node whose restoration to the committed root fails as well:
//     the commit is refused with the DRWA execution error, the cleanup
//     reports the failed restoration, the executor executes nothing further
//     and the node stop is requested (P-05).
func TestQualSP221HeadersExecutorOverTheRealBlockProcessorAfterAFailedRevert(t *testing.T) {
	for _, chain := range []string{"shard", "meta"} {
		for _, enforcing := range []bool{false, true} {
			name := chain + "/ordinary"
			if enforcing {
				name = chain + "/enforcing"
			}
			t.Run(name, func(t *testing.T) {
				build := func() *qualSP221BlockStore {
					if enforcing {
						return qualSP221NewBlockStore(t)
					}
					s := &qualSP221BlockStore{AccountsDB: integrationtests.CreateInMemoryShardAccountsDB()}
					s.credit(t, qualSP221BlockHolder, 10)
					root, err := s.Commit()
					require.NoError(t, err)
					s.root = root
					return s
				}
				user, peer := build(), build()
				if enforcing {
					user.failNext = -1
				}
				stop := make(chan endProcess.ArgEndProcess, 1)
				var reads atomic.Int64
				processor := &qualD26Executed{qualSP221Finisher: qualSP221Processor(t, chain, user, peer, nil, stop, &reads), store: user}

				headers := cache.NewHeaderBodyCache(config.HeaderBodyCacheConfig{})
				require.NoError(t, headers.AddOrReplace(cache.HeaderBodyPair{
					HeaderHash: []byte("hash-1"), Header: &block.Header{Nonce: 1, PrevHash: []byte("hash-0")}, Body: &block.Body{}}))
				executor, err := asyncExecution.NewHeadersExecutor(asyncExecution.ArgsHeadersExecutor{
					BlocksCache:      headers,
					ExecutionTracker: &processMocks.ExecutionTrackerStub{},
					BlockProcessor:   processor,
					BlockChain: &testscommon.ChainHandlerStub{
						GetLastExecutedBlockInfoCalled: func() (uint64, []byte, []byte) { return 0, []byte("hash-0"), nil },
					},
				})
				require.NoError(t, err)
				executor.StartExecution()
				defer func() { _ = executor.Close() }()

				if !enforcing {
					require.Eventually(t, func() bool { return processor.executed.Load() >= 3 }, 10*time.Second, 10*time.Millisecond,
						"the executor goes on executing")
					require.NoError(t, executor.Close())
					processor.mut.Lock()
					defer processor.mut.Unlock()
					require.GreaterOrEqual(t, len(processor.commitErr), 2)
					for _, commitErr := range processor.commitErr {
						require.NoError(t, commitErr, "the commit is not refused")
					}
					require.Empty(t, processor.revertErr, "no cleanup was needed")
					qualDRWAAssertStop(t, stop, false)
					require.NoError(t, user.RollbackFailure())
					root, rootErr := user.RootHash()
					require.NoError(t, rootErr)
					require.NotEqual(t, user.root, root, "the block's state was committed with the mutation whose revert failed, as upstream's store commits it")
					return
				}
				require.Eventually(t, func() bool {
					processor.mut.Lock()
					defer processor.mut.Unlock()
					return len(processor.revertErr) == 1
				}, 10*time.Second, 10*time.Millisecond)
				time.Sleep(1500 * time.Millisecond) // five times the executor's first retry delay
				require.EqualValues(t, 1, processor.executed.Load(), "nothing is executed after the failed restoration")
				processor.mut.Lock()
				defer processor.mut.Unlock()
				require.Len(t, processor.commitErr, 1)
				require.ErrorIs(t, processor.commitErr[0], vm.ErrDRWAExecution)
				require.ErrorIs(t, processor.commitErr[0], state.ErrRollbackFailed)
				require.Len(t, processor.revertErr, 1)
				require.ErrorIs(t, processor.revertErr[0], vm.ErrDRWAExecution)
				qualDRWAAssertStop(t, stop, true)
			})
		}
	}
}

// The lead on an enforcing node whose cleanup is upstream's RevertCurrentBlock
// (no system VM is configured in these processors, as on a shard): the
// execution left no failed revert, the commit failed, and the revert made by
// the CLEANUP fails in the real store. Pinned as it is: the cleanup itself
// reports nothing (upstream discards RevertCurrentBlock's result), the
// executor retries; the store retained the failure, and the next commit of
// the block processor is refused with the DRWA execution error, the store is
// restored to the committed root, and nothing of the block is committed.
func TestQualSP221EnforcingNodeRefusesTheNextCommitAfterTheCleanupsRevertFailed(t *testing.T) {
	for _, chain := range []string{"shard", "meta"} {
		t.Run(chain, func(t *testing.T) {
			user, peer := qualSP221NewBlockStore(t), qualSP221NewBlockStore(t)
			stop := make(chan endProcess.ArgEndProcess, 1)
			var reads atomic.Int64
			processor := &qualD26Executed{qualSP221Finisher: qualSP221Processor(t, chain, user, peer, nil, stop, &reads), store: user, cleanupFails: true}
			headers := cache.NewHeaderBodyCache(config.HeaderBodyCacheConfig{})
			require.NoError(t, headers.AddOrReplace(cache.HeaderBodyPair{
				HeaderHash: []byte("hash-1"), Header: &block.Header{Nonce: 1, PrevHash: []byte("hash-0")}, Body: &block.Body{}}))
			executor, err := asyncExecution.NewHeadersExecutor(asyncExecution.ArgsHeadersExecutor{
				BlocksCache:      headers,
				ExecutionTracker: &processMocks.ExecutionTrackerStub{},
				BlockProcessor:   processor,
				BlockChain: &testscommon.ChainHandlerStub{
					GetLastExecutedBlockInfoCalled: func() (uint64, []byte, []byte) { return 0, []byte("hash-0"), nil },
				},
			})
			require.NoError(t, err)
			executor.StartExecution()
			require.Eventually(t, func() bool {
				processor.mut.Lock()
				defer processor.mut.Unlock()
				return len(processor.commitErr) >= 2
			}, 20*time.Second, 10*time.Millisecond)
			require.NoError(t, executor.Close())
			processor.mut.Lock()
			defer processor.mut.Unlock()
			require.Same(t, errQualD26Commit, processor.commitErr[0])
			require.NoError(t, processor.revertErr[0], "the cleanup whose revert failed reports nothing: upstream's RevertCurrentBlock")
			require.ErrorIs(t, processor.commitErr[1], vm.ErrDRWAExecution, "the next commit is refused")
			require.ErrorIs(t, processor.commitErr[1], state.ErrRollbackFailed)
			qualDRWAAssertStop(t, stop, false)
			root, rootErr := user.RootHash()
			require.NoError(t, rootErr)
			require.Equal(t, user.root, root, "nothing of the block was committed")
		})
	}
}
