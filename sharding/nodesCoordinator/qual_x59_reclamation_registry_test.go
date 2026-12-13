package nodesCoordinator

import (
	"path/filepath"
	"strconv"
	"testing"

	"github.com/multiversx/mx-chain-core-go/data/block"
	"github.com/multiversx/mx-chain-core-go/marshal"
	"github.com/multiversx/mx-chain-go/storage/database"
	"github.com/multiversx/mx-chain-go/storage/storageunit"
	"github.com/stretchr/testify/require"
)

// An already installed set is copied into the native bootstrap registry. A
// fresh coordinator retrieves it from disk without an in-memory injection.
func TestQualX59NativeValidatorRegistrySurvivesCleanupAndReopen(t *testing.T) {
	path := filepath.Join(t.TempDir(), "native-registry")
	open := func() *storageunit.Unit {
		db, err := database.NewLevelDB(path, 0, 10, 10, 0)
		require.NoError(t, err)
		cache, err := storageunit.NewCache(storageunit.CacheConfig{Type: storageunit.LRUCache, Capacity: 10, Shards: 1})
		require.NoError(t, err)
		unit, err := storageunit.NewStorageUnit(cache, db)
		require.NoError(t, err)
		return unit
	}
	native := open()
	args := createArguments()
	args.BootStorer = native
	registryFactory, err := NewNodesCoordinatorRegistryFactory(&marshal.GogoProtoMarshalizer{}, 0)
	require.NoError(t, err)
	args.NodesCoordinatorRegistryFactory = registryFactory
	first, err := NewIndexHashedNodesCoordinator(args)
	require.NoError(t, err)
	const oldest uint32 = 3
	const checkpoint uint32 = 6
	genesis := first.nodesConfig[0]
	for epoch := oldest; epoch <= checkpoint; epoch++ {
		first.nodesConfig[epoch] = genesis
	}
	first.currentEpoch = checkpoint
	registry := first.NodesCoordinatorToRegistry(checkpoint)
	require.NoError(t, first.InstallDRWABootstrapReplaySets(registry, checkpoint, args.NbShards, 0, oldest))
	first.RetainDRWACheckpointValidatorSets()
	key := []byte("reclamation-proof-registry")
	first.savedStateKey = key
	tip := checkpoint + nodesCoordinatorStoredEpochs + 1
	for epoch := checkpoint + 1; epoch <= tip; epoch++ {
		first.nodesConfig[epoch] = genesis
		first.EpochStartAction(&block.HeaderV3{Epoch: epoch})
		require.Contains(t, first.nodesConfig, oldest)
	}
	expectedOld := first.NodesCoordinatorToRegistry(tip).GetEpochsConfig()[strconv.FormatUint(uint64(oldest), 10)]
	require.NotNil(t, expectedOld)
	require.NoError(t, native.Close())

	native = open()
	defer func() { require.NoError(t, native.Close()) }()
	args.BootStorer = native
	restarted, err := NewIndexHashedNodesCoordinator(args)
	require.NoError(t, err)
	require.NoError(t, restarted.InstallDRWABootstrapReplaySets(nil, 0, args.NbShards, 0, 0))
	require.NoError(t, restarted.LoadDRWAStateForReplay(key, oldest))
	require.Contains(t, restarted.nodesConfig, oldest)
	actualOld := restarted.NodesCoordinatorToRegistry(tip).GetEpochsConfig()[strconv.FormatUint(uint64(oldest), 10)]
	require.Equal(t, expectedOld, actualOld)
}
