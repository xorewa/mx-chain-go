package processing

import (
	"bytes"
	"fmt"
	"sync/atomic"
	"testing"
	"time"

	"github.com/multiversx/mx-chain-core-go/core"
	"github.com/multiversx/mx-chain-core-go/data"
	"github.com/multiversx/mx-chain-core-go/data/block"
	"github.com/stretchr/testify/require"

	"github.com/multiversx/mx-chain-go/config"
	"github.com/multiversx/mx-chain-go/process/asyncExecution"
	"github.com/multiversx/mx-chain-go/process/asyncExecution/cache"
	"github.com/multiversx/mx-chain-go/state"
	"github.com/multiversx/mx-chain-go/testscommon"
	"github.com/multiversx/mx-chain-go/testscommon/integrationtests"
	"github.com/multiversx/mx-chain-go/testscommon/processMocks"
)

func TestQualD87FactorySharesRollbackDecision(t *testing.T) {
	for _, shard := range []uint32{0, core.MetachainShardId} {
		for _, candidate := range []bool{false, true} {
			for _, startup := range []bool{false, true} {
				t.Run(fmt.Sprintf("shard=%d/candidate=%t/startup=%t", shard, candidate, startup), func(t *testing.T) {
					user := qualSP225ShardStore(t, bytes.Repeat([]byte{1}, 32))
					peer := integrationtests.CreateInMemoryShardAccountsDB()
					pcf := qualSP225Factory(t, shard, true, user, peer)
					if !candidate {
						pcf.drwaConfigurationCandidate = nil
					}
					if !startup {
						pcf.drwaInitialProgrammeStartup = nil
					}
					stores := map[state.AccountsDbIdentifier]state.AccountsAdapter{
						state.UserAccountsState: user, state.PeerAccountsState: peer,
					}
					var args asyncExecution.ArgsHeadersExecutor
					pcf.configureDRWARollbackExecutor(&args)
					require.NotNil(t, args.RollbackFailureEnforced)
					require.Equal(t, candidate && startup, *args.RollbackFailureEnforced)
					require.NoError(t, pcf.enforceDRWARollbackStatus(stores))
					for _, store := range []*state.AccountsDB{user, peer} {
						require.ErrorIs(t, store.RevertToSnapshot(store.JournalLen()+1), state.ErrSnapshotValueOutOfBounds)
						if *args.RollbackFailureEnforced {
							require.ErrorIs(t, store.RollbackFailure(), state.ErrRollbackFailed)
							_, err := store.Commit()
							require.ErrorIs(t, err, state.ErrRollbackFailed)
						} else {
							require.NoError(t, store.RollbackFailure())
						}
					}
				})
			}
		}
	}
}

// d87StoreRollbackProcessor only supplies a synthetic proposal result and
// delegates rollback to the account store. No transaction is executed.
type d87StoreRollbackProcessor struct {
	*processMocks.BlockProcessorStub
	store   *state.AccountsDB
	reverts atomic.Uint32
}

func (p *d87StoreRollbackProcessor) RevertBlockProposalState() error {
	defer p.reverts.Add(1)
	return p.store.RevertToSnapshot(p.store.JournalLen() + 1)
}

func TestQualD87FactoryExecutorAndStoreContainment(t *testing.T) {
	for _, shard := range []uint32{0, core.MetachainShardId} {
		t.Run(fmt.Sprint(shard), func(t *testing.T) {
			user := qualSP225ShardStore(t, bytes.Repeat([]byte{1}, 32))
			peer := integrationtests.CreateInMemoryShardAccountsDB()
			pcf := qualSP225Factory(t, shard, true, user, peer)
			require.NoError(t, pcf.enforceDRWARollbackStatus(map[state.AccountsDbIdentifier]state.AccountsAdapter{
				state.UserAccountsState: user, state.PeerAccountsState: peer,
			}))
			var attempts, commits, tracked, published atomic.Uint32
			processor := &d87StoreRollbackProcessor{store: user, BlockProcessorStub: &processMocks.BlockProcessorStub{
				ProcessBlockProposalCalled: func(data.HeaderHandler, []byte, data.BodyHandler) (data.BaseExecutionResultHandler, error) {
					attempts.Add(1)
					return nil, nil
				},
				CommitBlockProposalStateCalled: func(data.HeaderHandler, []byte) error {
					commits.Add(1)
					_, err := user.Commit()
					return err
				},
			}}
			headers := cache.NewHeaderBodyCache(config.HeaderBodyCacheConfig{})
			require.NoError(t, headers.AddOrReplace(cache.HeaderBodyPair{
				Header: &block.Header{Nonce: 1, PrevHash: []byte("previous")}, HeaderHash: []byte("proposal"), Body: &block.Body{},
			}))
			signal := make(chan uint64, 1)
			args := asyncExecution.ArgsHeadersExecutor{
				BlocksCache: headers,
				ExecutionTracker: &processMocks.ExecutionTrackerStub{AddExecutionResultCalled: func(data.BaseExecutionResultHandler) (bool, error) {
					tracked.Add(1)
					return true, nil
				}},
				BlockProcessor: processor,
				BlockChain: &testscommon.ChainHandlerStub{
					GetLastExecutedBlockInfoCalled: func() (uint64, []byte, []byte) { return 0, []byte("previous"), nil },
					SetLastExecutionInfoCalled:     func(data.HeaderHandler, data.BaseExecutionResultHandler) { published.Add(1) },
				},
				SignalProcessCompletionChan: signal,
			}
			pcf.configureDRWARollbackExecutor(&args)
			executor, err := asyncExecution.NewHeadersExecutor(args)
			require.NoError(t, err)
			executor.StartExecution()
			t.Cleanup(func() { require.NoError(t, executor.Close()) })
			require.Eventually(t, func() bool { return processor.reverts.Load() == 1 }, 5*time.Second, 10*time.Millisecond)
			require.ErrorIs(t, user.RollbackFailure(), state.ErrRollbackFailed)
			_, err = user.Commit()
			require.ErrorIs(t, err, state.ErrRollbackFailed)
			executor.ResumeExecution()
			// More than the initial 300 ms retry delay; no retry, commit,
			// publication or completion is permitted following the failure.
			time.Sleep(900 * time.Millisecond)
			require.EqualValues(t, 1, attempts.Load())
			require.EqualValues(t, 1, processor.reverts.Load())
			require.Zero(t, commits.Load())
			require.Zero(t, tracked.Load())
			require.Zero(t, published.Load())
			require.Empty(t, signal)
		})
	}
}
