package nodesCoordinator

import (
	"testing"

	"github.com/multiversx/mx-chain-core-go/core"
	"github.com/stretchr/testify/require"
)

// A shard bootstrap's last processed header can precede the metachain
// selection by one epoch. Both selected-epoch sets are still mandatory.
func TestQualR38DRWABootstrapShardEpochReadiness(t *testing.T) {
	args := createArguments()
	const selected uint32 = 2
	for _, tc := range []struct {
		name        string
		destination uint32
		stored      uint32
		wantError   error
	}{
		{"shard_previous", 0, selected - 1, nil},
		{"shard_current", 0, selected, nil},
		{"meta_current", core.MetachainShardId, selected, nil},
		{"meta_previous", core.MetachainShardId, selected - 1, ErrDRWABootstrapEpochMismatch},
		{"shard_older", 0, selected - 2, ErrDRWABootstrapEpochMismatch},
		{"shard_future", 0, selected + 1, ErrDRWABootstrapEpochMismatch},
		{"meta_future", core.MetachainShardId, selected + 1, ErrDRWABootstrapEpochMismatch},
		{"invalid_destination", 1, selected, ErrInvalidShardId},
	} {
		t.Run(tc.name, func(t *testing.T) {
			nc, err := NewIndexHashedNodesCoordinator(args)
			require.NoError(t, err)
			original := nc.nodesConfig[0]
			key := nc.GetSavedStateKey()
			registry := &NodesCoordinatorRegistry{CurrentEpoch: tc.stored, EpochsConfig: map[string]*EpochValidators{
				"1": epochNodesConfigToEpochValidators(original),
				"2": epochNodesConfigToEpochValidators(original),
			}}
			err = nc.InstallDRWABootstrapSets(registry, selected, args.NbShards, tc.destination)
			if tc.wantError != nil {
				require.ErrorIs(t, err, tc.wantError)
				require.Len(t, nc.nodesConfig, 1)
				require.Same(t, original, nc.nodesConfig[0])
				require.Zero(t, nc.currentEpoch)
				require.Zero(t, nc.drwaShardCount.Load())
				require.Equal(t, key, nc.GetSavedStateKey())
				return
			}
			require.NoError(t, err)
			require.Equal(t, selected, nc.currentEpoch)
			require.Equal(t, args.NbShards, nc.drwaShardCount.Load())
			require.Equal(t, tc.stored, registry.GetCurrentEpoch(), "do not normalize or alter upstream registry")
			for _, epoch := range []uint32{1, 2} {
				for _, shard := range []uint32{0, core.MetachainShardId} {
					keys, getErr := nc.GetAllEligibleValidatorsPublicKeysForShard(epoch, shard)
					require.NoError(t, getErr)
					var expected []string
					for _, v := range original.eligibleMap[shard] {
						expected = append(expected, string(v.PubKey()))
					}
					require.NotEmpty(t, expected)
					require.ElementsMatch(t, expected, keys)
				}
			}
			require.Equal(t, key, nc.GetSavedStateKey())
		})
	}
}

func TestQualR38DRWABootstrapGenesisAndRequiredSets(t *testing.T) {
	args := createArguments()
	nc, err := NewIndexHashedNodesCoordinator(args)
	require.NoError(t, err)
	original := nc.nodesConfig[0]
	key := nc.GetSavedStateKey()
	require.ErrorIs(t, nc.InstallDRWABootstrapSets(nil, 0, 0, 0), ErrInvalidNumberOfShards)
	require.ErrorIs(t, nc.InstallDRWABootstrapSets(nil, 2, args.NbShards, 0), ErrEpochNodesConfigDoesNotExist)
	require.ErrorIs(t, nc.InstallDRWABootstrapSets(&NodesCoordinatorRegistry{CurrentEpoch: 1}, 0, args.NbShards, 0), ErrDRWABootstrapEpochMismatch)
	for _, only := range []string{"1", "2"} {
		registry := &NodesCoordinatorRegistry{CurrentEpoch: 1, EpochsConfig: map[string]*EpochValidators{
			only: epochNodesConfigToEpochValidators(original),
		}}
		require.ErrorIs(t, nc.InstallDRWABootstrapSets(registry, 2, args.NbShards, 0), ErrEpochNodesConfigDoesNotExist)
		require.Same(t, original, nc.nodesConfig[0])
		require.Len(t, nc.nodesConfig, 1)
		require.Zero(t, nc.currentEpoch)
		require.Zero(t, nc.drwaShardCount.Load())
		require.Equal(t, key, nc.GetSavedStateKey())
	}
	require.NoError(t, nc.InstallDRWABootstrapSets(nil, 0, args.NbShards, 0))
	require.Zero(t, nc.currentEpoch)
	require.Equal(t, args.NbShards, nc.drwaShardCount.Load())
}
