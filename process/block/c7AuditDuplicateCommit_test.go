package block_test

import (
	"testing"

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
)

// C7 audit: a second V3 CommitBlock of a header that is already committed (consensus and sync may both
// be in flight for V3, see the CommitBlock comment) fails in checkBlockValidity and runs the deferred
// RevertHeaderV3OnCommit. It must not move the execution tracker behind the committed chain tip.
func TestC7Audit_DuplicateCommitOfCommittedHeaderKeepsTrackerAtTip(t *testing.T) {
	shardID := uint32(0)
	c := createV3CommitFailureChain(t, shardID)
	header := c.headers[2]

	coreComponents, dataComponents, bootstrapComponents, statusComponents := createComponentHolderMocks()
	coreComponents.IntMarsh = &marshal.GogoProtoMarshalizer{}
	coreComponents.Hash = sha256.NewSha256()
	dataComponents.BlockChain = c.blockChain
	store := initStore()
	epochsData := pruning.EpochArgs{StartingEpoch: 2, NumOfEpochsToKeep: 1, NumOfActivePersisters: 1}
	storer, err := pruning.NewPruningStorer(pruning.StorerArgs{
		PruningEnabled:   true,
		Identifier:       dataRetriever.ExecutionResultsUnit.String(),
		ShardCoordinator: storageMock.NewShardCoordinatorMock(0, 1),
		PathManager:      &testscommon.PathManagerStub{},
		CacheConf:        storageunit.CacheConfig{Type: storageunit.LRUCache, Capacity: 100, Shards: 1},
		PersisterFactory: &storageMock.PersisterFactoryStub{
			CreateCalled: func(_ string) (storage.Persister, error) { return database.NewMemDB(), nil },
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
	defer func() { _ = storer.Close() }()
	store.AddStorer(dataRetriever.ExecutionResultsUnit, storer)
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
	dataPool.HeadersCalled = func() dataRetriever.HeadersPool { return headersPool }
	postProcessTxs := cache.NewCacherStub()
	postProcessTxs.GetCalled = func(key []byte) (interface{}, bool) {
		return map[block.Type]map[string]data.TransactionHandler{}, true
	}
	dataPool.PostProcessTransactionsCalled = func() storage.Cacher { return postProcessTxs }
	dataComponents.DataPool = dataPool

	arguments := CreateMockArguments(coreComponents, dataComponents, bootstrapComponents, statusComponents)
	arguments.ExecutionManager = c.execManager
	arguments.ExecutionResultsVerifier = c.verifier
	arguments.ForkDetector = &mock.ForkDetectorMock{}
	arguments.BootStorer = &mock.BoostrapStorerMock{
		PutCalled:             func(round int64, bootData bootstrapStorage.BootstrapData) error { return nil },
		GetHighestRoundCalled: func() int64 { return 0 },
	}
	arguments.BlockTracker = mock.NewBlockTrackerMock(mock.NewOneShardCoordinatorMock(), createGenesisBlocks(mock.NewOneShardCoordinatorMock()))
	sp, err := blproc.NewShardProcessor(arguments)
	require.NoError(t, err)

	// first commit of n succeeds: the tracker notarizes the result of n-1
	require.NoError(t, sp.CommitBlock(header, &block.Body{}))
	require.Equal(t, c.hashes[2], c.blockChain.GetCurrentBlockHeaderHash())
	lastNotarized, err := c.execManager.GetLastNotarizedExecutionResult()
	require.NoError(t, err)
	require.Equal(t, uint64(384), lastNotarized.GetHeaderNonce())

	// the second commit of the same n fails its validity check and runs the deferred V3 revert
	err = sp.CommitBlock(header, &block.Body{})
	require.Error(t, err)
	t.Logf("second commit error: %v", err)
	require.Equal(t, c.hashes[2], c.blockChain.GetCurrentBlockHeaderHash(), "the chain tip stays n")

	lastNotarized, err = c.execManager.GetLastNotarizedExecutionResult()
	require.NoError(t, err)
	t.Logf("after the failed duplicate commit: lastNotarized=%d pending=%v", lastNotarized.GetHeaderNonce(), pendingNonces(t, c.execManager))
	require.Equal(t, uint64(384), lastNotarized.GetHeaderNonce(),
		"the tracker must keep the result of n-1 notarized: n, the chain tip, confirmed it")
	require.NotContains(t, pendingNonces(t, c.execManager), uint64(384), "the result of n-1 must not be pending again")
}
