package nodesCoordinator

import (
	"testing"

	"github.com/stretchr/testify/require"
)

func TestX51ReplayReadinessTracksInstalledDRWAShardScope(t *testing.T) {
	args := createArguments()
	coordinator, err := NewIndexHashedNodesCoordinator(args)
	require.NoError(t, err)
	require.False(t, coordinator.DRWAReplayReadinessEnabled(), "ordinary coordinator has no DRWA replay reader")

	genesis := coordinator.nodesConfig[0]
	registry := &NodesCoordinatorRegistry{CurrentEpoch: 2, EpochsConfig: map[string]*EpochValidators{
		"1": epochNodesConfigToEpochValidators(genesis),
		"2": epochNodesConfigToEpochValidators(genesis),
	}}
	require.NoError(t, coordinator.InstallDRWABootstrapSets(registry, 2, args.NbShards, 0))
	require.True(t, coordinator.DRWAReplayReadinessEnabled(), "installed shard scope requires strict replay reads")
	require.Equal(t, args.NbShards, coordinator.drwaShardCount.Load())
}
