package nodesCoordinator

import (
	"strconv"
	"testing"

	"github.com/multiversx/mx-chain-core-go/data/block"
	"github.com/multiversx/mx-chain-go/config"
	"github.com/stretchr/testify/require"
)

func TestQualX31DRWARuntimeReplayRegistryRetention(t *testing.T) {
	gap := uint32((config.GeneralSettingsConfig{}).EffectiveMaxProposalNonceGap())
	const selected uint32 = 40
	for _, tc := range []struct {
		name  string
		drwa  bool
		width uint32
	}{
		{"DRWA retains configured replay window", true, gap + 1},
		{"ordinary retains native four epochs", false, nodesCoordinatorStoredEpochs},
	} {
		t.Run(tc.name, func(t *testing.T) {
			args := createArguments()
			coordinator, err := NewIndexHashedNodesCoordinator(args)
			require.NoError(t, err)
			genesis := coordinator.nodesConfig[0]
			startup := &NodesCoordinatorRegistry{CurrentEpoch: selected, EpochsConfig: map[string]*EpochValidators{
				strconv.FormatUint(uint64(selected-1), 10): epochNodesConfigToEpochValidators(genesis),
				strconv.FormatUint(uint64(selected), 10):   epochNodesConfigToEpochValidators(genesis),
			}}
			if tc.drwa {
				require.NoError(t, coordinator.InstallDRWABootstrapReplaySets(startup, selected, args.NbShards, 0, selected-1))
				coordinator.RetainDRWARuntimeReplayHistory(uint64(gap))
			}

			// Include an epoch prepared ahead of the committed action. For
			// DRWA that extra set cannot evict the oldest live replay set.
			for epoch := selected - gap - 1; epoch <= selected+1; epoch++ {
				coordinator.nodesConfig[epoch] = genesis
			}
			coordinator.savedStateKey = []byte("runtime replay state")
			coordinator.EpochStartAction(&block.HeaderV3{Epoch: selected})
			oldest := selected - tc.width + 1
			require.Contains(t, coordinator.nodesConfig, oldest)
			require.NotContains(t, coordinator.nodesConfig, oldest-1)
			registry := coordinator.NodesCoordinatorToRegistry(selected)
			serializedOldest := oldest
			if !tc.drwa {
				serializedOldest++
			}
			require.Contains(t, registry.GetEpochsConfig(), strconv.FormatUint(uint64(serializedOldest), 10))
			require.NotContains(t, registry.GetEpochsConfig(), strconv.FormatUint(uint64(serializedOldest-1), 10))

			coordinator.EpochStartAction(&block.HeaderV3{Epoch: selected + 1})
			require.NotContains(t, coordinator.nodesConfig, oldest)
			require.Contains(t, coordinator.nodesConfig, oldest+1)
		})
	}
}

func TestQualX31DRWAValidatorRangeRejectsInvalidCoordinates(t *testing.T) {
	coordinator, err := NewIndexHashedNodesCoordinator(createArguments())
	require.NoError(t, err)
	require.ErrorIs(t, coordinator.requireDRWAEpochRange(coordinator.nodesConfig, 0, 0, 0), ErrInvalidNumberOfShards)
	require.ErrorIs(t, coordinator.requireDRWAEpochRange(coordinator.nodesConfig, 1, 0, 1), ErrDRWABootstrapEpochMismatch)
}
