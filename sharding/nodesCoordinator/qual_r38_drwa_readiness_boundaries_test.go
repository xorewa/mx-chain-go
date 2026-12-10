package nodesCoordinator

import (
	"bytes"
	"encoding/json"
	"testing"

	"github.com/multiversx/mx-chain-core-go/core"
	"github.com/stretchr/testify/require"
)

func TestQualR38DRWAReadinessMinimumAndSelector(t *testing.T) {
	args := createArguments()
	nc, err := NewIndexHashedNodesCoordinator(args)
	require.NoError(t, err)
	set := nc.nodesConfig[0]
	metaSize := uint32(len(set.eligibleMap[core.MetachainShardId]))
	shardSize := uint32(len(set.eligibleMap[0]))
	require.Positive(t, metaSize)
	require.Positive(t, shardSize)
	require.NotNil(t, set.selectors[core.MetachainShardId])
	require.NotNil(t, set.selectors[0])
	check := func(t *testing.T, shardMinimum, metaMinimum uint32, want error) {
		t.Helper()
		before, err := json.Marshal(epochNodesConfigToEpochValidators(set))
		require.NoError(t, err)
		metaSelector, shardSelector := set.selectors[core.MetachainShardId], set.selectors[0]
		key := bytes.Clone(nc.GetSavedStateKey())
		err = requireDRWAShardSets(set, args.NbShards, shardMinimum, metaMinimum)
		if want == nil {
			require.NoError(t, err)
		} else {
			require.ErrorIs(t, err, want)
		}
		after, err := json.Marshal(epochNodesConfigToEpochValidators(set))
		require.NoError(t, err)
		require.Equal(t, before, after)
		require.Equal(t, metaSelector, set.selectors[core.MetachainShardId])
		require.Equal(t, shardSelector, set.selectors[0])
		require.Same(t, set, nc.nodesConfig[0])
		require.Zero(t, nc.currentEpoch)
		require.Zero(t, nc.drwaShardCount.Load())
		require.Equal(t, key, nc.GetSavedStateKey())
	}
	t.Run("metachain below minimum", func(t *testing.T) {
		check(t, shardSize, metaSize+1, ErrSmallMetachainEligibleListSize)
		check(t, shardSize, metaSize, nil)
	})
	t.Run("metachain selector unavailable", func(t *testing.T) {
		saved := set.selectors[core.MetachainShardId]
		set.selectors[core.MetachainShardId] = nil
		check(t, shardSize, metaSize, ErrSmallMetachainEligibleListSize)
		set.selectors[core.MetachainShardId] = saved
		check(t, shardSize, metaSize, nil)
	})
	t.Run("shard below minimum", func(t *testing.T) {
		check(t, shardSize+1, metaSize, ErrSmallShardEligibleListSize)
		check(t, shardSize, metaSize, nil)
	})
}

func TestQualR38DRWANonGenesisRequiresRegistryEvenWithInstalledSets(t *testing.T) {
	args := createArguments()
	nc, err := NewIndexHashedNodesCoordinator(args)
	require.NoError(t, err)
	const selected uint32 = 2
	genesis := nc.nodesConfig[0]
	registry := &NodesCoordinatorRegistry{CurrentEpoch: selected, EpochsConfig: map[string]*EpochValidators{
		"1": epochNodesConfigToEpochValidators(genesis), "2": epochNodesConfigToEpochValidators(genesis),
	}}
	require.NoError(t, nc.InstallDRWABootstrapSets(registry, selected, args.NbShards, 0))
	require.NoError(t, nc.requireDRWAEpochSets(nc.nodesConfig, selected, args.NbShards))
	previous, current := nc.nodesConfig[1], nc.nodesConfig[2]
	before, err := json.Marshal(nc.NodesCoordinatorToRegistry(selected))
	require.NoError(t, err)
	key := bytes.Clone(nc.GetSavedStateKey())
	require.ErrorIs(t, nc.InstallDRWABootstrapSets(nil, selected, args.NbShards, 0), ErrEpochNodesConfigDoesNotExist)
	require.Equal(t, selected, nc.currentEpoch)
	require.Equal(t, args.NbShards, nc.drwaShardCount.Load())
	require.Same(t, previous, nc.nodesConfig[1])
	require.Same(t, current, nc.nodesConfig[2])
	require.Equal(t, key, nc.GetSavedStateKey())
	after, err := json.Marshal(nc.NodesCoordinatorToRegistry(selected))
	require.NoError(t, err)
	require.Equal(t, before, after)
	require.NoError(t, nc.InstallDRWABootstrapSets(registry, selected, args.NbShards, 0))
	after, err = json.Marshal(nc.NodesCoordinatorToRegistry(selected))
	require.NoError(t, err)
	require.Equal(t, before, after)
}
