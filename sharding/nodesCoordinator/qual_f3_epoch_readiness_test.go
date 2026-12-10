package nodesCoordinator

import (
	"errors"
	"github.com/multiversx/mx-chain-go/config"
	"github.com/multiversx/mx-chain-go/testscommon/chainParameters"
	"testing"

	"github.com/multiversx/mx-chain-core-go/core"
	"github.com/multiversx/mx-chain-core-go/data/block"
	"github.com/multiversx/mx-chain-core-go/data/endProcess"
	"github.com/multiversx/mx-chain-go/common"
	"github.com/multiversx/mx-chain-go/sharding/mock"
	"github.com/multiversx/mx-chain-go/testscommon/enableEpochsHandlerMock"
	"github.com/stretchr/testify/require"
)

func TestQualF3DRWARegistryTwoSetMinimum(t *testing.T) {
	args := createArguments()
	nc, err := NewIndexHashedNodesCoordinator(args)
	require.NoError(t, err)
	require.NoError(t, nc.InstallDRWABootstrapSets(nil, 0, args.NbShards, core.MetachainShardId))
	require.ErrorIs(t, nc.InstallDRWABootstrapSets(nil, 1, args.NbShards, core.MetachainShardId), ErrEpochNodesConfigDoesNotExist)

	genesis := epochNodesConfigToEpochValidators(nc.nodesConfig[0])
	registry := &NodesCoordinatorRegistry{CurrentEpoch: 1, EpochsConfig: map[string]*EpochValidators{"1": genesis}}
	require.ErrorIs(t, nc.InstallDRWABootstrapSets(registry, 1, args.NbShards, core.MetachainShardId), ErrEpochNodesConfigDoesNotExist)
	_, err = nc.GetAllEligibleValidatorsPublicKeysForShard(1, core.MetachainShardId)
	require.ErrorIs(t, err, ErrEpochNodesConfigDoesNotExist, "failed readiness must not install a part of the registry")
	registry.EpochsConfig["0"] = genesis
	require.NoError(t, nc.InstallDRWABootstrapSets(registry, 1, args.NbShards, core.MetachainShardId))
	for _, ep := range []uint32{0, 1} {
		for _, shard := range []uint32{0, core.MetachainShardId} {
			keys, lookupErr := nc.GetAllEligibleValidatorsPublicKeysForShard(ep, shard)
			require.NoError(t, lookupErr)
			require.NotEmpty(t, keys)
		}
	}
	require.Error(t, nc.InstallDRWABootstrapSets(registry, 2, args.NbShards, core.MetachainShardId))
	require.ErrorIs(t, nc.InstallDRWABootstrapSets(registry, 1, 0, core.MetachainShardId), ErrInvalidNumberOfShards)

	missing := epochNodesConfigToEpochValidators(nc.nodesConfig[0])
	delete(missing.EligibleValidators, "0")
	registry.EpochsConfig["0"] = missing
	require.Error(t, nc.InstallDRWABootstrapSets(registry, 1, args.NbShards, core.MetachainShardId))

	// The native getter's ordinary behavior with absent/empty sets remains
	// exactly the same, independent of the DRWA-specific startup check.
	ordinary, err := NewIndexHashedNodesCoordinator(args)
	require.NoError(t, err)
	keys, err := ordinary.GetAllEligibleValidatorsPublicKeysForShard(1, core.MetachainShardId)
	require.Empty(t, keys)
	require.ErrorIs(t, err, ErrEpochNodesConfigDoesNotExist)
}

func TestQualF3StrictPrepareAndEpochAction(t *testing.T) {
	args := createArguments()
	args.ChanStopNode = make(chan endProcess.ArgEndProcess, 1)
	nc, err := NewIndexHashedNodesCoordinator(args)
	require.NoError(t, err)
	require.NoError(t, nc.InstallDRWABootstrapSets(nil, 0, args.NbShards, core.MetachainShardId))
	require.Error(t, nc.PrepareDRWAEpoch(&block.MetaBlockV3{}, &block.Body{}))
	nc.EpochStartPrepare(&block.MetaBlockV3{}, &block.Body{})
	require.Equal(t, "drwaExecutionFailure", (<-args.ChanStopNode).Reason)
	nc.EpochStartAction(&block.MetaBlockV3{Epoch: 1})
	require.Equal(t, "drwaExecutionFailure", (<-args.ChanStopNode).Reason)
	require.EqualValues(t, 0, nc.currentEpoch)
	ordinary, err := NewIndexHashedNodesCoordinator(args)
	require.NoError(t, err)
	ordinary.EpochStartPrepare(&block.MetaBlockV3{}, &block.Body{})
	require.Empty(t, args.ChanStopNode)
}

func TestQualF3DRWARestartReadiness(t *testing.T) {
	args := createArguments()
	args.EnableEpochsHandler = &enableEpochsHandlerMock.EnableEpochsHandlerStub{
		GetActivationEpochCalled: func(flag core.EnableEpochFlag) uint32 {
			if flag == common.StakingV4Step2Flag {
				return stakingV4Epoch
			}
			return 0
		},
	}
	nc, err := NewIndexHashedNodesCoordinator(args)
	require.NoError(t, err)
	rated, err := NewIndexHashedNodesCoordinatorWithRater(nc, &mock.RaterMock{})
	require.NoError(t, err)
	require.NoError(t, rated.InstallDRWABootstrapSets(nil, 0, args.NbShards, core.MetachainShardId))
	genesis := nc.nodesConfig[0]
	key := []byte("unit registry missing previous")
	nc.nodesConfig = map[uint32]*epochNodesConfig{1: genesis}
	nc.currentEpoch = 1
	require.NoError(t, nc.saveState(key, 1))
	nc.nodesConfig = map[uint32]*epochNodesConfig{0: genesis}
	nc.currentEpoch = 0
	saved := nc.GetSavedStateKey()
	err = rated.LoadState(key)
	require.ErrorIs(t, err, ErrDRWAEpochReadiness)
	require.ErrorIs(t, err, ErrEpochNodesConfigDoesNotExist)
	require.EqualValues(t, 0, nc.currentEpoch)
	require.Equal(t, saved, nc.GetSavedStateKey())
	require.Len(t, nc.nodesConfig, 1)
	require.Same(t, genesis, nc.nodesConfig[0])
	// An ordinary coordinator on the identical persisted registry retains
	// native behavior; the missing previous map is not a DRWA failure.
	ordinary, err := NewIndexHashedNodesCoordinator(args)
	require.NoError(t, err)
	require.NoError(t, ordinary.LoadState(key))
	_, err = ordinary.GetAllEligibleValidatorsPublicKeysForShard(0, core.MetachainShardId)
	require.ErrorIs(t, err, ErrEpochNodesConfigDoesNotExist)
	good := []byte("unit registry both sets")
	nc.nodesConfig = map[uint32]*epochNodesConfig{0: genesis, 1: genesis}
	nc.currentEpoch = 1
	require.NoError(t, nc.saveState(good, 1))
	nc.nodesConfig = map[uint32]*epochNodesConfig{0: genesis}
	nc.currentEpoch = 0
	require.NoError(t, rated.LoadState(good))
	require.Len(t, nc.nodesConfig, 2)
	require.EqualValues(t, 1, nc.currentEpoch)
}

func TestQualF3NativeReadinessFailureBranches(t *testing.T) {
	args := createArguments()
	nc, err := NewIndexHashedNodesCoordinator(args)
	require.NoError(t, err)
	set := nc.nodesConfig[0]
	require.ErrorIs(t, requireDRWAShardSets(set, args.NbShards, 1, 0), ErrSmallMetachainEligibleListSize)
	require.ErrorIs(t, requireDRWAShardSets(set, args.NbShards, 0, 1), ErrSmallShardEligibleListSize)
	original := nc.chainParametersHandler
	failure := errors.New("controlled native configuration failure")
	nc.chainParametersHandler = &chainParameters.ChainParametersHandlerStub{ChainParametersForEpochCalled: func(uint32) (config.ChainParametersByEpochConfig, error) {
		return config.ChainParametersByEpochConfig{}, failure
	}}
	require.ErrorIs(t, nc.requireDRWAEpochSets(nc.nodesConfig, 0, args.NbShards), failure)
	nc.chainParametersHandler = original
	selector := set.selectors[0]
	delete(set.selectors, 0)
	require.ErrorIs(t, nc.requireDRWAEpochSets(nc.nodesConfig, 0, args.NbShards), ErrSmallShardEligibleListSize)
	set.selectors[0] = selector
	require.NoError(t, nc.requireDRWAEpochSets(nc.nodesConfig, 0, args.NbShards))
}
