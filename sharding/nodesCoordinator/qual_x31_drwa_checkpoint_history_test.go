package nodesCoordinator

import (
	"strconv"
	"testing"

	"github.com/multiversx/mx-chain-core-go/data/block"
	"github.com/multiversx/mx-chain-core-go/marshal"
	"github.com/stretchr/testify/require"
)

func TestQualX31DRWACheckpointHistorySurvivesNativeCoordinatorPruning(t *testing.T) {
	args := createArguments()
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
	snapshot := first.NodesCoordinatorToRegistry(checkpoint)
	require.NoError(t, first.InstallDRWABootstrapReplaySets(snapshot, checkpoint, args.NbShards, 0, oldest))
	pinning, ok := any(first).(interface{ RetainDRWACheckpointValidatorSets() })
	require.True(t, ok, "durable DRWA checkpoint retention is unavailable")
	pinning.RetainDRWACheckpointValidatorSets()
	const snapshotName = "checkpoint-validator-history"
	first.savedStateKey = []byte(snapshotName)

	// Exercise indexHashedNodesCoordinator.go:1051, the native post-epoch
	// pruning boundary, while the earlier checkpoint is still selectable.
	tip := checkpoint + nodesCoordinatorStoredEpochs + 1
	for epoch := checkpoint + 1; epoch <= tip; epoch++ {
		first.nodesConfig[epoch] = genesis
		first.EpochStartAction(&block.HeaderV3{Epoch: epoch})
		require.Contains(t, first.nodesConfig, oldest)
	}

	restarted, err := NewIndexHashedNodesCoordinator(args)
	require.NoError(t, err)
	registry := first.NodesCoordinatorToRegistry(tip)
	require.Contains(t, registry.GetEpochsConfig(), strconv.FormatUint(uint64(oldest), 10))
	require.NoError(t, restarted.InstallDRWABootstrapReplaySets(registry, tip, args.NbShards, 0, oldest))
	require.NoError(t, restarted.LoadDRWAStateForReplay([]byte(snapshotName), oldest))
	require.Contains(t, restarted.nodesConfig, oldest)
}
