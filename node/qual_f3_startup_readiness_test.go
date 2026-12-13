package node

import (
	"errors"
	"testing"

	"github.com/multiversx/mx-chain-core-go/core"

	"github.com/multiversx/mx-chain-go/sharding/nodesCoordinator"
	"github.com/multiversx/mx-chain-go/testscommon"
	"github.com/multiversx/mx-chain-go/testscommon/bootstrapMocks"
	"github.com/multiversx/mx-chain-go/testscommon/mainFactoryMocks"
	"github.com/multiversx/mx-chain-go/testscommon/shardingMocks"
	"github.com/stretchr/testify/require"
)

type qualF3StartupCoordinator struct {
	*shardingMocks.NodesCoordinatorMock
	install func(nodesCoordinator.NodesCoordinatorRegistryHandler, uint32, uint32, uint32) error
}

func (c *qualF3StartupCoordinator) InstallDRWABootstrapSets(r nodesCoordinator.NodesCoordinatorRegistryHandler, epoch, shards, destination uint32) error {
	return c.install(r, epoch, shards, destination)
}

func TestQualF3StartupReadinessBoundary(t *testing.T) {
	ordinary := &shardingMocks.NodesCoordinatorMock{}
	// A node without the configured DRWA input never touches the additional
	// bootstrap capability, including when it is unavailable.
	require.NoError(t, installDRWAStartupSets(false, ordinary, nil))
	require.Error(t, installDRWAStartupSets(true, ordinary, nil))
	registry := &nodesCoordinator.NodesCoordinatorRegistry{CurrentEpoch: 1}
	params := &bootstrapMocks.BootstrapParamsHandlerMock{}
	params.EpochCalled = func() uint32 { return 1 }
	params.NodesConfigCalled = func() nodesCoordinator.NodesCoordinatorRegistryHandler { return registry }
	components := &mainFactoryMocks.BootstrapComponentsStub{BootstrapParams: params, ShCoordinator: testscommon.NewMultiShardsCoordinatorMock(3)}
	missing := errors.Join(nodesCoordinator.ErrDRWAEpochReadiness, nodesCoordinator.ErrEpochNodesConfigDoesNotExist)
	var result error
	calls := 0
	coordinator := &qualF3StartupCoordinator{NodesCoordinatorMock: ordinary, install: func(r nodesCoordinator.NodesCoordinatorRegistryHandler, epoch, shards, destination uint32) error {
		calls++
		require.Same(t, registry, r)
		require.EqualValues(t, 1, epoch)
		require.EqualValues(t, 3, shards)
		require.Equal(t, components.ShardCoordinator().SelfId(), destination)
		return result
	}}
	require.NoError(t, installDRWAStartupSets(true, coordinator, components))
	components.ShCoordinator.(*testscommon.ShardsCoordinatorMock).CurrentShard = core.MetachainShardId
	require.NoError(t, installDRWAStartupSets(true, coordinator, components))
	result = missing
	require.ErrorIs(t, installDRWAStartupSets(true, coordinator, components), nodesCoordinator.ErrDRWAEpochReadiness)
	require.Equal(t, 3, calls)
}

type qualX31ReplayParams struct {
	*bootstrapMocks.BootstrapParamsHandlerMock
	oldest uint32
	known  bool
}

func (p *qualX31ReplayParams) DRWAReplayValidatorEpoch() (uint32, bool) {
	return p.oldest, p.known
}

type qualX31ReplayCoordinator struct {
	*qualF3StartupCoordinator
	installReplay func(nodesCoordinator.NodesCoordinatorRegistryHandler, uint32, uint32, uint32, uint32) error
}

func (c *qualX31ReplayCoordinator) InstallDRWABootstrapReplaySets(registry nodesCoordinator.NodesCoordinatorRegistryHandler, epoch, shards, destination, oldest uint32) error {
	return c.installReplay(registry, epoch, shards, destination, oldest)
}

func TestQualX31StartupUsesTheExactReplayValidatorRange(t *testing.T) {
	registry := &nodesCoordinator.NodesCoordinatorRegistry{CurrentEpoch: 7}
	params := &qualX31ReplayParams{
		BootstrapParamsHandlerMock: &bootstrapMocks.BootstrapParamsHandlerMock{
			EpochCalled:       func() uint32 { return 9 },
			NodesConfigCalled: func() nodesCoordinator.NodesCoordinatorRegistryHandler { return registry },
		},
		oldest: 5, known: true,
	}
	shard := testscommon.NewMultiShardsCoordinatorMock(2)
	components := &mainFactoryMocks.BootstrapComponentsStub{BootstrapParams: params, ShCoordinator: shard}
	legacyCalls := 0
	legacy := &qualF3StartupCoordinator{NodesCoordinatorMock: &shardingMocks.NodesCoordinatorMock{},
		install: func(nodesCoordinator.NodesCoordinatorRegistryHandler, uint32, uint32, uint32) error {
			legacyCalls++
			return nil
		},
	}
	require.EqualError(t, installDRWAStartupSets(true, legacy, components), "DRWA replay validator readiness is unavailable")
	require.Zero(t, legacyCalls)
	replayCalls := 0
	coordinator := &qualX31ReplayCoordinator{qualF3StartupCoordinator: legacy,
		installReplay: func(r nodesCoordinator.NodesCoordinatorRegistryHandler, epoch, shards, destination, oldest uint32) error {
			replayCalls++
			require.Same(t, registry, r)
			require.EqualValues(t, 9, epoch)
			require.EqualValues(t, 2, shards)
			require.EqualValues(t, shard.SelfId(), destination)
			require.EqualValues(t, 5, oldest)
			return nodesCoordinator.ErrDRWAEpochReadiness
		},
	}
	require.ErrorIs(t, installDRWAStartupSets(true, coordinator, components), nodesCoordinator.ErrDRWAEpochReadiness)
	require.Equal(t, 1, replayCalls)
	require.Zero(t, legacyCalls)

	params.known = false
	require.NoError(t, installDRWAStartupSets(true, coordinator, components))
	require.Equal(t, 1, legacyCalls)
	require.Equal(t, 1, replayCalls)
}
