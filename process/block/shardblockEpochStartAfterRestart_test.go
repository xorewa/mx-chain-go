package block

// A validator that shuffled into a new shard restarts with its storers built in
// the bootstrap epoch, then commits that shard's epoch-start block, which carries
// the execution result of the previous-epoch block. The test follows the
// CommitBlock order for header V3: SetProcessed notifies the epoch start,
// cleanExecutionResultsFromTracker, then saveExecutedData -> saveExecutionResult
// (PutInEpoch in the result's epoch), with the real ExecutionResults
// PruningStorer, execution manager, tracker and verifier.

import (
	"fmt"
	"os"
	"testing"
	"time"

	"github.com/multiversx/mx-chain-core-go/core"
	"github.com/multiversx/mx-chain-core-go/data"
	"github.com/multiversx/mx-chain-core-go/data/block"
	"github.com/multiversx/mx-chain-core-go/marshal"
	"github.com/stretchr/testify/require"

	"github.com/multiversx/mx-chain-go/common/statistics/disabled"
	"github.com/multiversx/mx-chain-go/config"
	"github.com/multiversx/mx-chain-go/dataRetriever"
	"github.com/multiversx/mx-chain-go/dataRetriever/blockchain"
	"github.com/multiversx/mx-chain-go/epochStart/notifier"
	"github.com/multiversx/mx-chain-go/process"
	asyncCache "github.com/multiversx/mx-chain-go/process/asyncExecution/cache"
	"github.com/multiversx/mx-chain-go/process/asyncExecution/executionManager"
	"github.com/multiversx/mx-chain-go/process/asyncExecution/executionTrack"
	"github.com/multiversx/mx-chain-go/sharding"
	"github.com/multiversx/mx-chain-go/storage/clean"
	dbRemoverDisabled "github.com/multiversx/mx-chain-go/storage/databaseremover/disabled"
	storageFactory "github.com/multiversx/mx-chain-go/storage/factory"
	"github.com/multiversx/mx-chain-go/storage/pruning"
	"github.com/multiversx/mx-chain-go/testscommon"
	testCache "github.com/multiversx/mx-chain-go/testscommon/cache"
	"github.com/multiversx/mx-chain-go/testscommon/nodeTypeProviderMock"
	"github.com/multiversx/mx-chain-go/testscommon/pool"
	"github.com/multiversx/mx-chain-go/testscommon/statusHandler"
)

// The localnet configuration of the stall: [StoragePruning] Enabled,
// ValidatorCleanOldEpochsData = true, ObserverCleanOldEpochsData = false,
// NumEpochsToKeep = 4, NumActivePersisters = 4, and [ExecutionResultsStorage].
func esrLocalnetConfig() config.Config {
	return config.Config{
		StoragePruning: config.StoragePruningConfig{
			Enabled:                     true,
			ValidatorCleanOldEpochsData: true,
			ObserverCleanOldEpochsData:  false,
			NumEpochsToKeep:             4,
			NumActivePersisters:         4,
		},
		ExecutionResultsStorage: config.StorageConfig{
			Cache: config.CacheConfig{
				Name:        "ExecutionResultsStorage",
				Capacity:    1000,
				Type:        "SizeLRU",
				SizeInBytes: 20971520,
			},
			DB: config.DBConfig{
				FilePath:          "ExecutionResults",
				Type:              "LvlDBSerial",
				BatchDelaySeconds: 2,
				MaxBatchSize:      100,
				MaxOpenFiles:      10,
			},
		},
	}
}

type esrDismissed struct{}

func (esrDismissed) DiscardStateAccessesForHeader(_ []byte) {}
func (esrDismissed) IsInterfaceNil() bool                   { return false }

// esrNewExecutionResultsStorer builds the ExecutionResults storer with the
// arguments of StorageServiceFactory.createPruningStorerArgs: real LevelDB
// persister factory, path manager and old-data cleaner, the disabled custom
// remover, and the epoch-start subscription handler that the shard trigger
// notifies.
func esrNewExecutionResultsStorer(t *testing.T, cfg config.Config, selfShard uint32, startingEpoch uint32, nodeType core.NodeType) (*pruning.PruningStorer, *notifierWrapper) {
	// Not t.TempDir(): PruningStorer's epoch-start handler opens the E+1
	// persister in a goroutine (pruningStorer.go registerHandler), which can
	// outlive Close and make the automatic TempDir cleanup fail.
	dbDir, err := os.MkdirTemp("", "esr-epoch-start-")
	require.NoError(t, err)
	pathManager, err := storageFactory.CreatePathManagerFromSinglePathString(dbDir)
	require.NoError(t, err)
	shardCoordinator, err := sharding.NewMultiShardCoordinator(3, selfShard)
	require.NoError(t, err)

	cleaner, err := clean.NewOldDataCleanerProvider(clean.ArgOldDataCleanerProvider{
		NodeTypeProvider: &nodeTypeProviderMock.NodeTypeProviderStub{
			GetTypeCalled: func() core.NodeType { return nodeType },
		},
		PruningStorerConfig: cfg.StoragePruning,
		ManagedPeersHolder:  &testscommon.ManagedPeersHolderStub{},
	})
	require.NoError(t, err)

	persisterFactory, err := storageFactory.NewPersisterFactory(cfg.ExecutionResultsStorage.DB)
	require.NoError(t, err)

	epochsData := pruning.EpochArgs{
		StartingEpoch:         startingEpoch,
		NumOfEpochsToKeep:     uint32(cfg.StoragePruning.NumEpochsToKeep),
		NumOfActivePersisters: uint32(cfg.StoragePruning.NumActivePersisters),
	}
	essh := notifier.NewEpochStartSubscriptionHandler()
	epochNotifier := &notifierWrapper{essh: essh}
	shardID := core.GetShardIDString(shardCoordinator.SelfId())
	args := pruning.StorerArgs{
		Identifier:                cfg.ExecutionResultsStorage.DB.FilePath,
		PruningEnabled:            cfg.StoragePruning.Enabled,
		OldDataCleanerProvider:    cleaner,
		CustomDatabaseRemover:     dbRemoverDisabled.NewDisabledCustomDatabaseRemover(),
		ShardCoordinator:          shardCoordinator,
		CacheConf:                 storageFactory.GetCacherFromConfig(cfg.ExecutionResultsStorage.Cache),
		PathManager:               pathManager,
		DbPath:                    pathManager.PathForEpoch(shardID, startingEpoch, cfg.ExecutionResultsStorage.DB.FilePath),
		PersisterFactory:          persisterFactory,
		Notifier:                  essh,
		MaxBatchSize:              cfg.ExecutionResultsStorage.DB.MaxBatchSize,
		EnabledDbLookupExtensions: false,
		PersistersTracker:         pruning.NewPersistersTracker(epochsData),
		EpochsData:                epochsData,
		StateStatsHandler:         disabled.NewStateStatistics(),
	}
	storer, err := pruning.NewPruningStorer(args)
	require.NoError(t, err)
	t.Cleanup(func() {
		time.Sleep(300 * time.Millisecond)
		_ = storer.Close()
		_ = os.RemoveAll(dbDir)
	})

	return storer, epochNotifier
}

type notifierWrapper struct {
	essh interface {
		NotifyAll(hdr data.HeaderHandler)
		NotifyAllPrepare(metaHdr data.HeaderHandler, body data.BodyHandler)
	}
}

func esrHash(nonce uint64) []byte { return []byte(fmt.Sprintf("hdr-%d", nonce)) }

func esrExecResult(nonce uint64, round uint64, epoch uint32) *block.ExecutionResult {
	return &block.ExecutionResult{
		BaseExecutionResult: &block.BaseExecutionResult{
			HeaderHash:  esrHash(nonce),
			HeaderNonce: nonce,
			HeaderRound: round,
			HeaderEpoch: epoch,
			RootHash:    []byte(fmt.Sprintf("root-%d", nonce)),
		},
	}
}

func esrInfo(t *testing.T, notarizedInRound uint64, er *block.ExecutionResult, shard uint32) *block.ExecutionResultInfo {
	info, err := process.CreateLastExecutionResultInfoFromExecutionResult(notarizedInRound, er, shard)
	require.NoError(t, err)
	return info.(*block.ExecutionResultInfo)
}

// The scenario at the epoch-3 start of shard 1:
// head 384 (epoch 2, round 721) carries ER 383; header 385 (epoch 3, round 723,
// epoch-start) carries ER 384 (epoch 2).
type esrScenario struct {
	startingEpoch uint32
	epochStart    uint32
	nodeType      core.NodeType
}

func esrRun(t *testing.T, sc esrScenario) (saveBeforeErr error, saveAtCommitErr error, verifyAfterErr error, pendingAfter int, lastNotarizedAfter uint64) {
	const shard = uint32(1)
	cfg := esrLocalnetConfig()
	marshaller := &marshal.GogoProtoMarshalizer{}

	storer, epochNotifier := esrNewExecutionResultsStorer(t, cfg, shard, sc.startingEpoch, sc.nodeType)
	store := dataRetriever.NewChainStorer()
	store.AddStorer(dataRetriever.ExecutionResultsUnit, storer)

	prevEpoch := sc.epochStart - 1
	headNonce := uint64(384)
	er383 := esrExecResult(headNonce-1, 719, prevEpoch)
	er384 := esrExecResult(headNonce, 721, prevEpoch)
	er385 := esrExecResult(headNonce+1, 723, sc.epochStart)

	head := &block.HeaderV3{
		Nonce: headNonce, Round: 721, Epoch: prevEpoch, ShardID: shard,
		LastExecutionResult: esrInfo(t, 721, er383, shard),
		ExecutionResults:    []*block.ExecutionResult{er383},
	}
	epochStartHdr := &block.HeaderV3{
		Nonce: headNonce + 1, Round: 723, Epoch: sc.epochStart, ShardID: shard,
		PrevHash:            esrHash(headNonce),
		EpochStartMetaHash:  []byte("epoch-start-meta"),
		LastExecutionResult: esrInfo(t, 723, er384, shard),
		ExecutionResults:    []*block.ExecutionResult{er384},
	}
	require.True(t, epochStartHdr.IsStartOfEpochBlock())

	chain, err := blockchain.NewBlockChain(&statusHandler.AppStatusHandlerStub{})
	require.NoError(t, err)
	require.NoError(t, chain.SetCurrentBlockHeaderAndHash(esrHash(headNonce), head))

	tracker, err := executionTrack.NewExecutionResultsTracker(esrDismissed{})
	require.NoError(t, err)
	require.NoError(t, tracker.SetLastNotarizedResult(er383))
	shardCoordinator, _ := sharding.NewMultiShardCoordinator(3, shard)
	manager, err := executionManager.NewExecutionManager(executionManager.ArgsExecutionManager{
		BlocksCache:             asyncCache.NewHeaderBodyCache(config.HeaderBodyCacheConfig{Capacity: 100}),
		ExecutionResultsTracker: tracker,
		BlockChain:              chain,
		Headers: &pool.HeadersPoolStub{
			GetHeaderByHashCalled: func(hash []byte) (data.HeaderHandler, error) {
				if string(hash) == string(esrHash(headNonce)) {
					return head, nil
				}
				if string(hash) == string(esrHash(headNonce-1)) {
					return &block.HeaderV3{Nonce: headNonce - 1, Round: 719, Epoch: prevEpoch, ShardID: shard}, nil
				}
				return nil, fmt.Errorf("header not found")
			},
		},
		PostProcessTransactions: &testCache.CacherStub{},
		ExecutedMiniBlocks:      &testCache.CacherStub{},
		StorageService:          store,
		Marshaller:              marshaller,
		ShardCoordinator:        shardCoordinator,
	})
	require.NoError(t, err)
	verifier, err := NewExecutionResultsVerifier(chain, manager)
	require.NoError(t, err)

	bp := &baseProcessor{
		marshalizer:              marshaller,
		store:                    store,
		shardCoordinator:         shardCoordinator,
		executionManager:         manager,
		executionResultsVerifier: verifier,
	}

	// 384 was executed after the soft restart.
	_, err = tracker.AddExecutionResult(er384)
	require.NoError(t, err)
	// Before the epoch-start commit, epoch-(E-1) saves work, as they did for 380-384.
	saveBeforeErr = bp.SaveExecutionResult(er383)

	// syncBlockV3 selects 385: verification passes and 385 is executed.
	require.NoError(t, verifier.VerifyHeaderExecutionResults(epochStartHdr))
	_, err = tracker.AddExecutionResult(er385)
	require.NoError(t, err)

	// CommitBlock(385), in its order (shardblock.go):
	// SetProcessed -> trigger.go NotifyAll(shardHdr) -> PruningStorer.changeEpoch.
	epochNotifier.essh.NotifyAll(epochStartHdr)
	// cleanExecutionResultsFromTracker(header).
	require.NoError(t, bp.cleanExecutionResultsFromTracker(epochStartHdr))
	// saveExecutedData -> saveExecutionResult(ER 384, epoch E-1).
	saveAtCommitErr = bp.SaveExecutionResult(er384)
	if saveAtCommitErr != nil {
		// Deferred error path of CommitBlock for header V3.
		bp.RevertHeaderV3OnCommit(epochStartHdr)
		require.NoError(t, chain.SetCurrentBlockHeaderAndHash(esrHash(headNonce), head))
		// The sync loop retries 385 against the same head.
		verifyAfterErr = verifier.VerifyHeaderExecutionResults(epochStartHdr)
	}

	pending, err := tracker.GetPendingExecutionResults()
	require.NoError(t, err)
	lastNotarized, err := tracker.GetLastNotarizedExecutionResult()
	require.NoError(t, err)

	return saveBeforeErr, saveAtCommitErr, verifyAfterErr, len(pending), lastNotarized.GetHeaderNonce()
}

func TestShardProcessor_ShuffledInValidatorCommitsEpochStartBlockSavesPreviousEpochResult(t *testing.T) {
	saveBefore, saveAtCommit, verifyAfter, pending, lastNotarized := esrRun(t, esrScenario{
		startingEpoch: 3, epochStart: 3, nodeType: core.NodeTypeValidator,
	})
	t.Logf("saveBefore=%v saveAtCommit=%v verifyAfter=%v pending=%d lastNotarized=%d",
		saveBefore, saveAtCommit, verifyAfter, pending, lastNotarized)

	require.NoError(t, saveBefore)
	require.NoError(t, saveAtCommit, "committing the epoch-start block must store the previous-epoch execution result")
}

func TestShardProcessor_EpochStartBlockSavesPreviousEpochResultControls(t *testing.T) {
	cases := []struct {
		name string
		sc   esrScenario
	}{
		{"validator running since epoch 2 crosses into 3", esrScenario{startingEpoch: 2, epochStart: 3, nodeType: core.NodeTypeValidator}},
		{"observer bootstrapped in 3", esrScenario{startingEpoch: 3, epochStart: 3, nodeType: core.NodeTypeObserver}},
		{"validator bootstrapped in 4 commits epoch-4 start", esrScenario{startingEpoch: 4, epochStart: 4, nodeType: core.NodeTypeValidator}},
		{"validator bootstrapped in 2 commits epoch-2 start", esrScenario{startingEpoch: 2, epochStart: 2, nodeType: core.NodeTypeValidator}},
		{"validator bootstrapped in 5 commits epoch-5 start", esrScenario{startingEpoch: 5, epochStart: 5, nodeType: core.NodeTypeValidator}},
	}
	for _, c := range cases {
		c := c
		t.Run(c.name, func(t *testing.T) {
			saveBefore, saveAtCommit, verifyAfter, pending, lastNotarized := esrRun(t, c.sc)
			t.Logf("saveBefore=%v saveAtCommit=%v verifyAfter=%v pending=%d lastNotarized=%d",
				saveBefore, saveAtCommit, verifyAfter, pending, lastNotarized)
			require.NoError(t, saveBefore)
			require.NoError(t, saveAtCommit)
		})
	}
}
