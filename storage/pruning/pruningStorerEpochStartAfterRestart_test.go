package pruning_test

import (
	"fmt"
	"os"
	"testing"
	"time"

	"github.com/multiversx/mx-chain-core-go/core"
	"github.com/multiversx/mx-chain-core-go/data/block"
	"github.com/stretchr/testify/require"

	"github.com/multiversx/mx-chain-go/common/statistics/disabled"
	"github.com/multiversx/mx-chain-go/config"
	"github.com/multiversx/mx-chain-go/epochStart/notifier"
	"github.com/multiversx/mx-chain-go/sharding"
	"github.com/multiversx/mx-chain-go/storage/clean"
	dbRemoverDisabled "github.com/multiversx/mx-chain-go/storage/databaseremover/disabled"
	"github.com/multiversx/mx-chain-go/storage/factory"
	"github.com/multiversx/mx-chain-go/storage/pruning"
	"github.com/multiversx/mx-chain-go/testscommon"
	"github.com/multiversx/mx-chain-go/testscommon/nodeTypeProviderMock"
)

// The localnet configuration where a shuffled validator stalled at the
// epoch-3 start: [StoragePruning] Enabled, ValidatorCleanOldEpochsData = true,
// ObserverCleanOldEpochsData = false, NumEpochsToKeep = 4,
// NumActivePersisters = 4, and the [ExecutionResultsStorage] unit.
func epochStartRestartConfig(numEpochsToKeep int, numActivePersisters int) config.Config {
	return config.Config{
		StoragePruning: config.StoragePruningConfig{
			Enabled:                     true,
			ValidatorCleanOldEpochsData: true,
			ObserverCleanOldEpochsData:  false,
			NumEpochsToKeep:             uint64(numEpochsToKeep),
			NumActivePersisters:         uint64(numActivePersisters),
		},
		ExecutionResultsStorage: config.StorageConfig{
			Cache: config.CacheConfig{Name: "ExecutionResultsStorage", Capacity: 1000, Type: "SizeLRU", SizeInBytes: 20971520},
			DB: config.DBConfig{
				FilePath: "ExecutionResults", Type: "LvlDBSerial",
				BatchDelaySeconds: 2, MaxBatchSize: 100, MaxOpenFiles: 10,
			},
		},
	}
}

type epochStartRestartStorer struct {
	storer *pruning.PruningStorer
	notify func(epoch uint32)
}

// newEpochStartRestartStorer builds the ExecutionResults storer with the same
// arguments as StorageServiceFactory.createPruningStorerArgs. startingEpoch is
// the bootstrap epoch the node's storers are created in (nodeRunner storerEpoch),
// as after a shuffle soft restart. The notifier is the real epoch-start
// subscription handler that the shard trigger's SetProcessed notifies.
func newEpochStartRestartStorer(t *testing.T, cfg config.Config, startingEpoch uint32, nodeType core.NodeType) *epochStartRestartStorer {
	dir, err := os.MkdirTemp("", "pruning-epoch-start-restart-")
	require.NoError(t, err)
	pathManager, err := factory.CreatePathManagerFromSinglePathString(dir)
	require.NoError(t, err)
	shardCoordinator, err := sharding.NewMultiShardCoordinator(3, 1)
	require.NoError(t, err)
	cleaner, err := clean.NewOldDataCleanerProvider(clean.ArgOldDataCleanerProvider{
		NodeTypeProvider:    &nodeTypeProviderMock.NodeTypeProviderStub{GetTypeCalled: func() core.NodeType { return nodeType }},
		PruningStorerConfig: cfg.StoragePruning,
		ManagedPeersHolder:  &testscommon.ManagedPeersHolderStub{},
	})
	require.NoError(t, err)
	persisterFactory, err := factory.NewPersisterFactory(cfg.ExecutionResultsStorage.DB)
	require.NoError(t, err)

	epochsData := pruning.EpochArgs{
		StartingEpoch:         startingEpoch,
		NumOfEpochsToKeep:     uint32(cfg.StoragePruning.NumEpochsToKeep),
		NumOfActivePersisters: uint32(cfg.StoragePruning.NumActivePersisters),
	}
	epochStartNotifier := notifier.NewEpochStartSubscriptionHandler()
	storer, err := pruning.NewPruningStorer(pruning.StorerArgs{
		Identifier:             cfg.ExecutionResultsStorage.DB.FilePath,
		PruningEnabled:         cfg.StoragePruning.Enabled,
		OldDataCleanerProvider: cleaner,
		CustomDatabaseRemover:  dbRemoverDisabled.NewDisabledCustomDatabaseRemover(),
		ShardCoordinator:       shardCoordinator,
		CacheConf:              factory.GetCacherFromConfig(cfg.ExecutionResultsStorage.Cache),
		PathManager:            pathManager,
		DbPath:                 pathManager.PathForEpoch(core.GetShardIDString(1), startingEpoch, cfg.ExecutionResultsStorage.DB.FilePath),
		PersisterFactory:       persisterFactory,
		Notifier:               epochStartNotifier,
		MaxBatchSize:           cfg.ExecutionResultsStorage.DB.MaxBatchSize,
		PersistersTracker:      pruning.NewPersistersTracker(epochsData),
		EpochsData:             epochsData,
		StateStatsHandler:      disabled.NewStateStatistics(),
	})
	require.NoError(t, err)
	t.Cleanup(func() {
		// the epoch-start handler opens the next-epoch persister in a goroutine
		time.Sleep(300 * time.Millisecond)
		_ = storer.Close()
		_ = os.RemoveAll(dir)
	})

	return &epochStartRestartStorer{
		storer: storer,
		notify: func(epoch uint32) {
			epochStartNotifier.NotifyAll(&block.HeaderV3{Epoch: epoch, ShardID: 1, EpochStartMetaHash: []byte("epoch start meta")})
			time.Sleep(50 * time.Millisecond)
		},
	}
}

func putInEpochKey(epoch uint32, label string) []byte {
	return []byte(fmt.Sprintf("%s-%d", label, epoch))
}

// A validator that shuffled into a new shard restarts with its storers built in
// the bootstrap epoch E, then commits that shard's epoch-start block of E, which
// carries the execution result of an epoch E-1 block. The epoch-start
// notification must not drop epochs inside the keep window.
func TestPruningStorer_EpochStartAfterRestartKeepsEpochsInsideKeepWindow(t *testing.T) {
	t.Parallel()

	for numEpochsToKeep := 2; numEpochsToKeep <= 6; numEpochsToKeep++ {
		for startingEpoch := uint32(1); startingEpoch <= uint32(numEpochsToKeep)+2; startingEpoch++ {
			numEpochsToKeep, startingEpoch := numEpochsToKeep, startingEpoch
			name := fmt.Sprintf("keep=%d active=%d bootstrap epoch=%d", numEpochsToKeep, numEpochsToKeep, startingEpoch)
			t.Run(name, func(t *testing.T) {
				t.Parallel()

				s := newEpochStartRestartStorer(t, epochStartRestartConfig(numEpochsToKeep, numEpochsToKeep), startingEpoch, core.NodeTypeValidator)
				previousEpoch := startingEpoch - 1
				require.NoError(t, s.storer.PutInEpoch(putInEpochKey(previousEpoch, "before"), []byte("v"), previousEpoch))

				s.notify(startingEpoch)

				require.NoError(t, s.storer.PutInEpoch(putInEpochKey(previousEpoch, "after"), []byte("v"), previousEpoch),
					"epoch %d is inside the keep window of epoch %d", previousEpoch, startingEpoch)
				value, err := s.storer.GetFromEpoch(putInEpochKey(previousEpoch, "before"), previousEpoch)
				require.NoError(t, err)
				require.Equal(t, []byte("v"), value)
			})
		}
	}
}

// The live case: bootstrap epoch 3 with NumEpochsToKeep = NumActivePersisters = 4.
func TestPruningStorer_ShuffledInValidatorCommitsEpochThreeStartBlock(t *testing.T) {
	t.Parallel()

	s := newEpochStartRestartStorer(t, epochStartRestartConfig(4, 4), 3, core.NodeTypeValidator)
	require.NoError(t, s.storer.PutInEpoch([]byte("result of nonce 383"), []byte("v"), 2))

	s.notify(3)

	require.NoError(t, s.storer.PutInEpoch([]byte("result of nonce 384"), []byte("v"), 2))
	oldest, err := s.storer.GetOldestEpoch()
	require.NoError(t, err)
	require.Equal(t, uint32(0), oldest)
}

// Ordinary pruning is unchanged: a validator running from genesis still drops
// the epochs that fall outside the keep window, and keeps the ones inside it.
func TestPruningStorer_EpochStartFromGenesisStillPrunesOutsideKeepWindow(t *testing.T) {
	t.Parallel()

	s := newEpochStartRestartStorer(t, epochStartRestartConfig(4, 4), 0, core.NodeTypeValidator)
	for epoch := uint32(1); epoch <= 6; epoch++ {
		s.notify(epoch)
		require.NoError(t, s.storer.PutInEpoch(putInEpochKey(epoch-1, "previous"), []byte("v"), epoch-1))
	}

	oldest, err := s.storer.GetOldestEpoch()
	require.NoError(t, err)
	require.Equal(t, uint32(3), oldest)
	require.EqualError(t, s.storer.PutInEpoch([]byte("k"), []byte("v"), 2), "put in epoch: persister for epoch 2 not found")
	require.NoError(t, s.storer.PutInEpoch([]byte("k"), []byte("v"), 3))
}

// Observers with ObserverCleanOldEpochsData = false keep every epoch, as before.
func TestPruningStorer_EpochStartAfterRestartObserverKeepsEpochs(t *testing.T) {
	t.Parallel()

	s := newEpochStartRestartStorer(t, epochStartRestartConfig(4, 4), 3, core.NodeTypeObserver)
	s.notify(3)
	require.NoError(t, s.storer.PutInEpoch([]byte("k"), []byte("v"), 2))
	oldest, err := s.storer.GetOldestEpoch()
	require.NoError(t, err)
	require.Equal(t, uint32(0), oldest)
}
