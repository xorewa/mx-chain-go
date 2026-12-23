package block_test

import (
	"path/filepath"
	"testing"

	"github.com/multiversx/mx-chain-core-go/core"
	"github.com/multiversx/mx-chain-core-go/data"
	"github.com/multiversx/mx-chain-core-go/data/block"
	"github.com/multiversx/mx-chain-go/common/holders"
	"github.com/multiversx/mx-chain-go/dataRetriever"
	"github.com/multiversx/mx-chain-go/process"
	processBlock "github.com/multiversx/mx-chain-go/process/block"
	"github.com/multiversx/mx-chain-go/process/block/processedMb"
	"github.com/multiversx/mx-chain-go/process/mock"
	"github.com/multiversx/mx-chain-go/state"
	"github.com/multiversx/mx-chain-go/testscommon"
	"github.com/multiversx/mx-chain-go/testscommon/enableEpochsHandlerMock"
	"github.com/multiversx/mx-chain-go/testscommon/integrationtests"
	"github.com/multiversx/mx-chain-go/vm"
	"github.com/stretchr/testify/require"
)

// A failed revert after an incomplete destination shard header leaves the
// first header's native mutation staged. The next header must not execute on
// that state. The ordinary node keeps its existing best-effort continuation.
func TestQualY10SP221MetaIncompleteShardRevertStopsNextHeader(t *testing.T) {
	for _, mode := range []string{"DRWA", "ordinary", "DRWA_persisted"} {
		t.Run(mode, func(t *testing.T) {
			enforcing := mode != "ordinary"
			persisted := mode == "DRWA_persisted"
			storeDir := t.TempDir()
			firstHash, secondHash := []byte("first header"), []byte("second header")
			first := &block.Header{ShardID: 0, Nonce: 1, Round: 1,
				MiniBlockHeaders: []block.MiniBlockHeader{{Hash: []byte("first mb"), SenderShardID: 0, ReceiverShardID: core.MetachainShardId}}}
			second := &block.Header{ShardID: 1, Nonce: 1, Round: 2,
				MiniBlockHeaders: []block.MiniBlockHeader{{Hash: []byte("second mb"), SenderShardID: 1, ReceiverShardID: core.MetachainShardId}}}
			pool := initDataPool()
			pool.TransactionsCalled = func() dataRetriever.ShardedDataCacherNotifier { return testscommon.NewShardedDataStub() }
			pool.HeadersCalled = func() dataRetriever.HeadersPool {
				return &mock.HeadersCacherStub{
					RegisterHandlerCalled: func(func(data.HeaderHandler, []byte)) {},
					GetHeaderByNonceAndShardIdCalled: func(nonce uint64, shard uint32) ([]data.HeaderHandler, [][]byte, error) {
						if nonce == 1 && shard == 0 {
							return []data.HeaderHandler{first}, [][]byte{firstHash}, nil
						}
						if nonce == 1 && shard == 1 {
							return []data.HeaderHandler{second}, [][]byte{secondHash}, nil
						}
						return nil, nil, nil
					},
					NoncesCalled:  func(uint32) []uint64 { return []uint64{1} },
					MaxSizeCalled: func() int { return 1000 },
				}
			}
			newStore := func(name string) *qualSP221BlockStore {
				if persisted {
					store := &qualSP221BlockStore{AccountsDB: integrationtests.CreateAccountsDB(
						integrationtests.CreateStorer(filepath.Join(storeDir, name)),
						&enableEpochsHandlerMock.EnableEpochsHandlerStub{})}
					store.EnforceRollbackFailure()
					store.credit(t, qualSP221BlockHolder, 10)
					root, err := store.Commit()
					require.NoError(t, err)
					store.root = root
					return store
				}
				if enforcing {
					return qualSP221NewBlockStore(t)
				}
				store := &qualSP221BlockStore{AccountsDB: integrationtests.CreateInMemoryShardAccountsDB()}
				store.credit(t, qualSP221BlockHolder, 10)
				root, err := store.Commit()
				require.NoError(t, err)
				store.root = root
				return store
			}
			user, peer := newStore("user"), newStore("peer")
			calls := 0
			coordinator := &testscommon.TransactionCoordinatorMock{
				CreateMbsAndProcessCrossShardTransactionsDstMeCalled: func(_ data.HeaderHandler, _ map[string]*processedMb.ProcessedMiniBlockInfo,
					_ func() bool, _ func() bool, _ bool, _ bool, _ process.GasProcessingPolicy) (block.MiniBlockSlice, uint32, bool, error) {
					calls++
					if calls == 1 {
						user.credit(t, qualSP221BlockMarker, 5)
						user.failNext = 1
						return nil, 0, false, nil
					}
					if enforcing {
						require.ErrorIs(t, user.RollbackFailure(), state.ErrRollbackFailed, "second header sees the unrestored first mutation")
					} else {
						require.NoError(t, user.RollbackFailure(), "ordinary store retains upstream behavior")
					}
					return nil, 0, true, nil
				},
			}
			coreComponents, dataComponents, bootstrapComponents, statusComponents := createMockComponentHolders()
			bootstrapComponents.Coordinator = &mock.ShardCoordinatorStub{
				NumberOfShardsCalled: func() uint32 { return 2 },
				SelfIdCalled:         func() uint32 { return core.MetachainShardId },
			}
			dataComponents.DataPool = pool
			args := createMockMetaArguments(coreComponents, dataComponents, bootstrapComponents, statusComponents)
			args.AccountsDB[state.UserAccountsState], args.AccountsDB[state.PeerAccountsState] = user, peer
			args.DRWARollbackEnforced = enforcing
			args.TxCoordinator = coordinator
			args.BlockTracker.AddTrackedHeader(first, firstHash)
			args.BlockTracker.AddTrackedHeader(second, secondHash)
			processor, err := processBlock.NewMetaProcessor(args)
			require.NoError(t, err)
			body, err := processor.CreateBlockBody(&block.MetaBlock{Round: 3}, func() bool { return true })
			if enforcing {
				require.Equal(t, 1, calls, "no second header can run on a partially reverted account state")
				require.ErrorIs(t, err, vm.ErrDRWAExecution)
				require.ErrorIs(t, err, state.ErrSnapshotValueOutOfBounds)
				require.Equal(t, vm.DRWANodeLocal, vm.ClassOfDRWAError(err))
				require.Nil(t, body)
				failure := user.RollbackFailure()
				require.ErrorIs(t, failure, state.ErrRollbackFailed)
				committed, commitErr := user.Commit()
				require.Nil(t, committed)
				require.Same(t, failure, commitErr, "partial mutation cannot commit")
				require.NoError(t, user.RecreateTrie(holders.NewDefaultRootHashesHolder(user.root)))
				user.requireCommittedState(t)
				if persisted {
					root := user.root
					closeStore := func(store *qualSP221BlockStore) {
						view, viewErr := store.GetTrie(store.root)
						require.NoError(t, viewErr)
						manager := view.GetStorageManager()
						require.NoError(t, view.Close())
						require.NoError(t, store.Close())
						require.NoError(t, manager.Close())
					}
					closeStore(user)
					closeStore(peer)
					reopened := &qualSP221BlockStore{AccountsDB: integrationtests.CreateAccountsDB(
						integrationtests.CreateStorer(filepath.Join(storeDir, "user")),
						&enableEpochsHandlerMock.EnableEpochsHandlerStub{}), root: root}
					require.NotNil(t, reopened.AccountsDB)
					t.Cleanup(func() { closeStore(reopened) })
					require.NoError(t, reopened.RecreateTrie(holders.NewDefaultRootHashesHolder(root)))
					reopened.requireCommittedState(t)
					got, rootErr := reopened.RootHash()
					require.NoError(t, rootErr)
					require.Equal(t, root, got)
				}
				return
			}
			require.NoError(t, err)
			require.NotNil(t, body)
			require.Equal(t, 2, calls, "ordinary node keeps the upstream continuation")
		})
	}
}
