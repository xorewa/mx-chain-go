//go:build linux

package node

import (
	"testing"

	"github.com/multiversx/mx-chain-core-go/core"
	"github.com/multiversx/mx-chain-go/common/operationmodes"
	"github.com/multiversx/mx-chain-go/config"
	"github.com/multiversx/mx-chain-go/sharding/nodesCoordinator"
	"github.com/multiversx/mx-chain-go/testscommon"
	"github.com/multiversx/mx-chain-go/testscommon/bootstrapMocks"
	"github.com/multiversx/mx-chain-go/testscommon/mainFactoryMocks"
	"github.com/multiversx/mx-chain-go/testscommon/shardingMocks"
	"github.com/stretchr/testify/require"
)

// Reuse the actual soft-restart lifecycle and persisted identity reader. The
// new component assembly is represented only at its bootstrap parameter
// boundary: epochStart/bootstrap's native-save test separately proves the
// registry coordinate that upstream writes. This is not a network launch.
func TestQualR38SoftRestartDestinationForwarding(t *testing.T) {
	pin := qualR22ExecutingPin(t)
	for _, tc := range []struct {
		name                string
		destination, stored uint32
	}{
		{"shard_to_shard", 1, 1},
		{"shard_to_meta", core.MetachainShardId, 2},
		{"meta_to_shard", 0, 1},
		{"same_shard", 0, 2},
		{"inactive_observer_destination", 2, 1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			runner, persist := qualR22SoftRestartFixture(t, pin)
			require.NoError(t, runner.prepareDRWAComponentCycle())
			persist()
			qualR22FinishShuffle(t, runner)
			require.NoError(t, runner.prepareDRWAComponentCycle())
			require.True(t, runner.configs.DRWAInitialProgrammeStartup.Persisted)
			require.Empty(t, runner.configs.GeneralConfig.GeneralSettings.DRWAInitialProgrammeInputs)
			// Labelled bootstrap coordinate fixture; native writer and actual
			// readiness checks are tested in their respective owning packages.
			registry := &nodesCoordinator.NodesCoordinatorRegistry{CurrentEpoch: tc.stored}
			params := &bootstrapMocks.BootstrapParamsHandlerMock{
				EpochCalled:       func() uint32 { return 2 },
				NodesConfigCalled: func() nodesCoordinator.NodesCoordinatorRegistryHandler { return registry },
			}
			components := &mainFactoryMocks.BootstrapComponentsStub{
				BootstrapParams: params,
				ShCoordinator:   &testscommon.ShardsCoordinatorMock{NoShards: 3, CurrentShard: tc.destination},
			}
			calls := 0
			coordinator := &qualF3StartupCoordinator{
				NodesCoordinatorMock: &shardingMocks.NodesCoordinatorMock{},
				install: func(got nodesCoordinator.NodesCoordinatorRegistryHandler, epoch, shards, destination uint32) error {
					calls++
					require.Same(t, registry, got)
					require.Equal(t, tc.stored, got.GetCurrentEpoch())
					require.EqualValues(t, 2, epoch)
					require.EqualValues(t, 3, shards)
					require.Equal(t, tc.destination, destination)
					return nil
				},
			}
			require.NoError(t, installDRWAStartupSets(true, coordinator, components))
			require.Equal(t, 1, calls)
			require.NoError(t, installDRWAStartupSets(false, coordinator, nil))
			require.Equal(t, 1, calls, "ordinary startup never enters DRWA readiness")
		})
	}
}

// The historical-balances option is applied before the configured runner
// admission boundary. This observes the mode gate only, using the retained
// labelled synthetic startup fixture; it is not deployment admission.
func TestQualR38HistoricalBalancesStartupMode(t *testing.T) {
	runner, persist := qualR22SoftRestartFixture(t, qualR22ExecutingPin(t))
	cfg := runner.configs
	cfg.PreferencesConfig = &config.Preferences{}
	cfg.FlagsConfig.OperationMode = operationmodes.OperationModeHistoricalBalances
	cfg.GeneralConfig.GeneralSettings.StartInEpochEnabled = true
	require.NoError(t, ValidateDRWAStartupMode(cfg))

	operationmodes.ProcessHistoricalBalancesMode(&testscommon.LoggerStub{}, cfg)
	require.True(t, operationmodes.IsInHistoricalBalancesMode(cfg))
	require.False(t, cfg.GeneralConfig.GeneralSettings.StartInEpochEnabled)
	require.NoError(t, ValidateDRWAStartupMode(cfg))
	require.NoError(t, runner.prepareDRWAComponentCycle())

	persist()
	qualR22FinishShuffle(t, runner)
	require.True(t, runner.configs.DRWAInitialProgrammeStartup.Persisted)
	require.NoError(t, runner.prepareDRWAComponentCycle())
	require.False(t, runner.configs.GeneralConfig.GeneralSettings.StartInEpochEnabled)
}
