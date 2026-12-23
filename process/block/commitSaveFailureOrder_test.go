package block_test

import (
	"errors"
	"fmt"
	"strings"
	"sync"
	"testing"

	"github.com/multiversx/mx-chain-core-go/core"
	"github.com/multiversx/mx-chain-core-go/data"
	"github.com/multiversx/mx-chain-core-go/data/block"
	"github.com/multiversx/mx-chain-core-go/hashing/sha256"
	"github.com/multiversx/mx-chain-core-go/marshal"
	"github.com/stretchr/testify/require"

	"github.com/multiversx/mx-chain-go/common/statistics/disabled"
	"github.com/multiversx/mx-chain-go/dataRetriever"
	blproc "github.com/multiversx/mx-chain-go/process/block"
	"github.com/multiversx/mx-chain-go/process/block/bootstrapStorage"
	"github.com/multiversx/mx-chain-go/process/mock"
	"github.com/multiversx/mx-chain-go/storage"
	"github.com/multiversx/mx-chain-go/storage/database"
	storageMock "github.com/multiversx/mx-chain-go/storage/mock"
	"github.com/multiversx/mx-chain-go/storage/pruning"
	"github.com/multiversx/mx-chain-go/storage/storageunit"
	"github.com/multiversx/mx-chain-go/testscommon"
	"github.com/multiversx/mx-chain-go/testscommon/cache"
	"github.com/multiversx/mx-chain-go/testscommon/processMocks"
)

// createExecutionResultsStorerWithoutEpoch returns a real pruning storer that only holds the
// persister of the given epoch: a PutInEpoch for any other epoch fails like the live node's
// "persister for epoch 2 not found"
func createExecutionResultsStorerWithoutEpoch(t *testing.T, onlyEpoch uint32) storage.Storer {
	epochsData := pruning.EpochArgs{
		StartingEpoch:         onlyEpoch,
		NumOfEpochsToKeep:     1,
		NumOfActivePersisters: 1,
	}
	storer, err := pruning.NewPruningStorer(pruning.StorerArgs{
		PruningEnabled:   true,
		Identifier:       dataRetriever.ExecutionResultsUnit.String(),
		ShardCoordinator: storageMock.NewShardCoordinatorMock(0, 1),
		PathManager:      &testscommon.PathManagerStub{},
		CacheConf:        storageunit.CacheConfig{Type: storageunit.LRUCache, Capacity: 100, Shards: 1},
		PersisterFactory: &storageMock.PersisterFactoryStub{
			CreateCalled: func(_ string) (storage.Persister, error) {
				return database.NewMemDB(), nil
			},
		},
		Notifier:               &storageMock.EpochStartNotifierStub{},
		EpochsData:             epochsData,
		PersistersTracker:      pruning.NewPersistersTracker(epochsData),
		OldDataCleanerProvider: &testscommon.OldDataCleanerProviderStub{},
		CustomDatabaseRemover:  &testscommon.CustomDatabaseRemoverStub{},
		MaxBatchSize:           1,
		StateStatsHandler:      disabled.NewStateStatistics(),
	})
	require.NoError(t, err)
	t.Cleanup(func() {
		_ = storer.Close()
	})

	return storer
}

type commitFailureObservations struct {
	mut                       sync.Mutex
	bootStorerPuts            []bootstrapStorage.BootstrapData
	removeLastNotarizedCalls  int
	executedBlockNoncesInPool []uint64
	pendingMiniBlocksReverts  int
	pendingMiniBlocksAdds     int
}

func (o *commitFailureObservations) bootStorer() *mock.BoostrapStorerMock {
	return &mock.BoostrapStorerMock{
		PutCalled: func(round int64, bootData bootstrapStorage.BootstrapData) error {
			o.mut.Lock()
			o.bootStorerPuts = append(o.bootStorerPuts, bootData)
			o.mut.Unlock()
			return nil
		},
		GetHighestRoundCalled: func() int64 {
			return 0
		},
	}
}

// A V3 commit of the final header n that fails to persist the execution result of n-1 must leave
// nothing that names n as committed and must undo what it changed, so that n can be committed on retry:
// no bootstrap record for n, the cross and self notarized headers it added removed, the transaction
// pool still tracking n-1, and the result of n-1 pending again in the execution tracker
func TestShardProcessor_CommitBlockV3FailedExecutionResultSaveLeavesRetryableState(t *testing.T) {
	t.Parallel()

	testCases := []struct {
		name               string
		storerEpoch        uint32
		onExecutedBlockErr error
		expectedErr        string
	}{
		{
			// the live failure: the pruning storer has no persister for the epoch of the result
			name:        "execution result save fails",
			storerEpoch: 7,
			expectedErr: "persister for epoch 2 not found",
		},
		{
			// the save succeeds, then the transaction pool fails to drop the executed block
			name:               "transaction pool update fails after the save",
			storerEpoch:        2,
			onExecutedBlockErr: errors.New("tx pool failure"),
			expectedErr:        "tx pool failure",
		},
	}

	for _, tc := range testCases {
		tc := tc
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			shardID := uint32(0)
			c := createV3CommitFailureChain(t, shardID)
			failedHeader := c.headers[2]

			observed := &commitFailureObservations{}

			coreComponents, dataComponents, bootstrapComponents, statusComponents := createComponentHolderMocks()
			coreComponents.IntMarsh = &marshal.GogoProtoMarshalizer{}
			coreComponents.Hash = sha256.NewSha256()
			dataComponents.BlockChain = c.blockChain
			store := initStore()
			store.AddStorer(dataRetriever.ExecutionResultsUnit, createExecutionResultsStorerWithoutEpoch(t, tc.storerEpoch))
			dataComponents.Storage = store
			dataPool := initDataPool()
			headersPool := &mock.HeadersCacherStub{
				GetHeaderByHashCalled: func(hash []byte) (data.HeaderHandler, error) {
					for i, h := range c.hashes {
						if string(h) == string(hash) {
							return c.headers[i], nil
						}
					}
					return nil, storage.ErrKeyNotFound
				},
			}
			dataPool.HeadersCalled = func() dataRetriever.HeadersPool {
				return headersPool
			}
			// the executed n-1 produced no intermediate transactions
			postProcessTxs := cache.NewCacherStub()
			postProcessTxs.GetCalled = func(key []byte) (interface{}, bool) {
				return map[block.Type]map[string]data.TransactionHandler{}, true
			}
			dataPool.PostProcessTransactionsCalled = func() storage.Cacher {
				return postProcessTxs
			}
			dataPool.Transactions().(*testscommon.ShardedDataCacheNotifierMock).OnExecutedBlockCalled = func(blockHeader data.HeaderHandler, rootHash []byte) error {
				observed.mut.Lock()
				observed.executedBlockNoncesInPool = append(observed.executedBlockNoncesInPool, blockHeader.GetNonce())
				observed.mut.Unlock()
				if blockHeader.GetNonce() == 384 {
					return tc.onExecutedBlockErr
				}
				return nil
			}
			dataComponents.DataPool = dataPool

			arguments := CreateMockArguments(coreComponents, dataComponents, bootstrapComponents, statusComponents)
			arguments.ExecutionManager = c.execManager
			arguments.ExecutionResultsVerifier = c.verifier
			arguments.ForkDetector = &mock.ForkDetectorMock{}
			arguments.BootStorer = observed.bootStorer()
			blockTracker := mock.NewBlockTrackerMock(mock.NewOneShardCoordinatorMock(), createGenesisBlocks(mock.NewOneShardCoordinatorMock()))
			blockTracker.RemoveLastNotarizedHeadersCalled = func() {
				observed.mut.Lock()
				observed.removeLastNotarizedCalls++
				observed.mut.Unlock()
			}
			arguments.BlockTracker = blockTracker

			sp, err := blproc.NewShardProcessor(arguments)
			require.NoError(t, err)

			err = sp.CommitBlock(failedHeader, &block.Body{})
			require.Error(t, err)
			require.True(t, strings.Contains(err.Error(), tc.expectedErr), "unexpected commit error: %v", err)

			observed.mut.Lock()
			defer observed.mut.Unlock()

			require.Equal(t, c.hashes[1], c.blockChain.GetCurrentBlockHeaderHash(), "the head goes back to n-1")
			require.Empty(t, observed.bootStorerPuts, "no bootstrap record may name the header whose commit failed")
			require.Equal(t, 1, observed.removeLastNotarizedCalls, "the notarized headers added by the failed commit are removed")
			if tc.onExecutedBlockErr == nil {
				require.NotContains(t, observed.executedBlockNoncesInPool, uint64(384),
					"the transaction pool keeps tracking n-1, the parent of the retried proposal")
			}

			lastNotarized, err := c.execManager.GetLastNotarizedExecutionResult()
			require.NoError(t, err)
			require.Equal(t, uint64(383), lastNotarized.GetHeaderNonce())
			require.Equal(t, []uint64{384}, pendingNonces(t, c.execManager))
			require.NoError(t, c.verifier.VerifyHeaderExecutionResults(failedHeader), "header n must verify on retry")
		})
	}
}

func TestMetaProcessor_CommitBlockV3FailedExecutionResultSaveLeavesRetryableState(t *testing.T) {
	t.Parallel()

	// a failing pending miniblocks revert is only logged: the rest of the revert still runs
	for _, revertErr := range []error{nil, errors.New("revert failed")} {
		revertErr := revertErr
		t.Run(fmt.Sprintf("pending miniblocks revert error %v", revertErr), func(t *testing.T) {
			t.Parallel()

			shardID := core.MetachainShardId
			c := createV3CommitFailureChain(t, shardID)
			failedHeader := c.headers[2]

			observed := &commitFailureObservations{}

			coreComponents, dataComponents, bootstrapComponents, statusComponents := createMockComponentHolders()
			coreComponents.IntMarsh = &marshal.GogoProtoMarshalizer{}
			coreComponents.Hash = sha256.NewSha256()
			dataComponents.BlockChain = c.blockChain
			store := initStore()
			store.AddStorer(dataRetriever.ExecutionResultsUnit, createExecutionResultsStorerWithoutEpoch(t, 7))
			dataComponents.Storage = store
			dataPool := initDataPool()
			headersPool := &mock.HeadersCacherStub{
				GetHeaderByHashCalled: func(hash []byte) (data.HeaderHandler, error) {
					for i, h := range c.hashes {
						if string(h) == string(hash) {
							return c.headers[i], nil
						}
					}
					return nil, storage.ErrKeyNotFound
				},
			}
			dataPool.HeadersCalled = func() dataRetriever.HeadersPool {
				return headersPool
			}
			// the executed n-1 produced no intermediate transactions
			postProcessTxs := cache.NewCacherStub()
			postProcessTxs.GetCalled = func(key []byte) (interface{}, bool) {
				return map[block.Type]map[string]data.TransactionHandler{}, true
			}
			dataPool.PostProcessTransactionsCalled = func() storage.Cacher {
				return postProcessTxs
			}
			dataPool.Transactions().(*testscommon.ShardedDataCacheNotifierMock).OnExecutedBlockCalled = func(blockHeader data.HeaderHandler, rootHash []byte) error {
				observed.mut.Lock()
				observed.executedBlockNoncesInPool = append(observed.executedBlockNoncesInPool, blockHeader.GetNonce())
				observed.mut.Unlock()
				return nil
			}
			dataComponents.DataPool = dataPool

			arguments := createMockMetaArguments(coreComponents, dataComponents, bootstrapComponents, statusComponents)
			arguments.ExecutionManager = c.execManager
			arguments.ExecutionResultsVerifier = c.verifier
			arguments.ForkDetector = &mock.ForkDetectorMock{}
			arguments.BootStorer = observed.bootStorer()
			arguments.PendingMiniBlocksHandler = &mock.PendingMiniBlocksHandlerStub{
				AddProcessedHeaderCalled: func(handler data.HeaderHandler) error {
					observed.mut.Lock()
					observed.pendingMiniBlocksAdds++
					observed.mut.Unlock()
					return nil
				},
				RevertHeaderCalled: func(handler data.HeaderHandler) error {
					observed.mut.Lock()
					observed.pendingMiniBlocksReverts++
					observed.mut.Unlock()
					return revertErr
				},
			}
			blockTracker := mock.NewBlockTrackerMock(mock.NewOneShardCoordinatorMock(), createGenesisBlocks(mock.NewOneShardCoordinatorMock()))
			blockTracker.RemoveLastNotarizedHeadersCalled = func() {
				observed.mut.Lock()
				observed.removeLastNotarizedCalls++
				observed.mut.Unlock()
			}
			arguments.BlockTracker = blockTracker

			mp, err := blproc.NewMetaProcessor(arguments)
			require.NoError(t, err)

			err = mp.CommitBlock(failedHeader, &block.Body{})
			require.Error(t, err)
			require.True(t, strings.Contains(err.Error(), "persister for epoch 2 not found"), "unexpected commit error: %v", err)

			observed.mut.Lock()
			defer observed.mut.Unlock()

			require.Equal(t, c.hashes[1], c.blockChain.GetCurrentBlockHeaderHash(), "the head goes back to n-1")
			require.Empty(t, observed.bootStorerPuts, "no bootstrap record may name the header whose commit failed")
			require.Equal(t, 1, observed.removeLastNotarizedCalls, "the notarized headers added by the failed commit are removed")
			require.Equal(t, observed.pendingMiniBlocksAdds, observed.pendingMiniBlocksReverts,
				"the pending miniblocks toggled by the failed commit are toggled back")

			lastNotarized, err := c.execManager.GetLastNotarizedExecutionResult()
			require.NoError(t, err)
			require.Equal(t, uint64(383), lastNotarized.GetHeaderNonce())
			require.Equal(t, []uint64{384}, pendingNonces(t, c.execManager))
			require.NoError(t, c.verifier.VerifyHeaderExecutionResults(failedHeader), "header n must verify on retry")
		})
	}
}

// The restore of the confirmed execution results is a step of its own, which CommitBlock only takes
// when its own tracker cleanup ran; RevertHeaderV3OnCommit keeps its upstream behaviour and only
// removes the pending results from the header nonce up
func TestBaseProcessor_RevertHeaderV3OnCommitAndTheRestoreOfConfirmedResults(t *testing.T) {
	t.Parallel()

	for _, restoreErr := range []error{nil, errors.New("restore failed")} {
		restoreErr := restoreErr
		t.Run(fmt.Sprintf("restore error %v", restoreErr), func(t *testing.T) {
			t.Parallel()

			calls := make([]string, 0, 2)
			header := &block.HeaderV3{Nonce: 385}
			coreComponents, dataComponents, bootstrapComponents, statusComponents := createComponentHolderMocks()
			arguments := CreateMockArguments(coreComponents, dataComponents, bootstrapComponents, statusComponents)
			arguments.ExecutionManager = &processMocks.ExecutionManagerMock{
				RestoreConfirmedExecutionResultsCalled: func(h data.HeaderHandler) (bool, error) {
					require.Equal(t, header, h)
					calls = append(calls, "restore")
					return restoreErr == nil, restoreErr
				},
				RemoveAtNonceAndHigherCalled: func(nonce uint64) error {
					require.Equal(t, uint64(385), nonce)
					calls = append(calls, "remove")
					return errors.New("remove failed")
				},
			}
			sp, err := blproc.NewShardProcessor(arguments)
			require.NoError(t, err)

			sp.RestoreConfirmedExecutionResultsOnCommit(header)
			require.Equal(t, []string{"restore"}, calls)

			calls = calls[:0]
			sp.RevertHeaderV3OnCommit(header)
			require.Equal(t, []string{"remove"}, calls, "the revert of a commit never restores confirmed execution results")

			calls = calls[:0]
			sp.RestoreConfirmedExecutionResultsOnCommit(&block.Header{Nonce: 385})
			sp.RestoreConfirmedExecutionResultsOnCommit(nil)
			sp.RevertHeaderV3OnCommit(&block.Header{Nonce: 385})
			sp.RevertHeaderV3OnCommit(nil)
			require.Empty(t, calls, "only V3 headers are reverted this way")
		})
	}
}
