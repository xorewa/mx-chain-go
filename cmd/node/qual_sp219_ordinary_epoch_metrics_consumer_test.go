package main

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/multiversx/mx-chain-core-go/data/block"
	"github.com/multiversx/mx-chain-go/common"
	"github.com/multiversx/mx-chain-go/common/chainparametersnotifier"
	"github.com/multiversx/mx-chain-go/config"
	"github.com/multiversx/mx-chain-go/config/overridableConfig"
	"github.com/multiversx/mx-chain-go/epochStart/notifier"
	"github.com/multiversx/mx-chain-go/sharding"
	"github.com/multiversx/mx-chain-go/statusHandler"
	"github.com/multiversx/mx-chain-go/testscommon"
	"github.com/multiversx/mx-chain-go/testscommon/enableEpochsHandlerMock"
	logger "github.com/multiversx/mx-chain-logger-go"
	"github.com/stretchr/testify/require"
	"github.com/urfave/cli"
)

// Offline status metrics observe the ordinary configuration notification
// chain. No node, consensus, finality or selected runtime is instantiated.
func TestQualSP219OrdinaryEpochMetricsConsumer(t *testing.T) {
	raw, err := os.ReadFile("config/config.toml")
	require.NoError(t, err)
	path := filepath.Join(t.TempDir(), "ordinary-main.toml")
	require.NoError(t, os.WriteFile(path, raw, 0600))

	app := cli.NewApp()
	app.Flags = getFlags()
	invocations := 0
	app.Action = func(ctx *cli.Context) error {
		invocations++
		log := logger.GetOrCreate("qual-ordinary-epoch-metrics")
		cfg, loadErr := readConfigs(ctx, log)
		require.NoError(t, loadErr)
		require.Equal(t, path, cfg.ConfigurationPathsHolder.MainConfig)
		require.NoError(t, overridableConfig.OverrideConfigValues(cfg.PreferencesConfig.Preferences.OverridableConfigTomlValues, cfg))
		require.NoError(t, applyFlags(ctx, cfg, getFlagsConfig(ctx, log), log))

		params := cfg.GeneralConfig.GeneralSettings.ChainParametersByEpoch
		require.Len(t, params, 3)
		require.Equal(t, []uint32{0, 1, 2}, []uint32{params[0].EnableEpoch, params[1].EnableEpoch, params[2].EnableEpoch})
		status, statusErr := statusHandler.NewStatusMetrics(&enableEpochsHandlerMock.EnableEpochsHandlerStub{}, &testscommon.EnableRoundsHandlerStub{})
		require.NoError(t, statusErr)
		metrics, metricsErr := statusHandler.NewChainParamsMetricsHandler(status)
		require.NoError(t, metricsErr)

		events := notifier.NewEpochStartSubscriptionHandler()
		paramsNotifier := chainparametersnotifier.NewChainParametersNotifier()
		holder, holderErr := sharding.NewChainParametersHolder(sharding.ArgsChainParametersHolder{
			EpochStartEventNotifier: events,
			ChainParameters:         params,
			ChainParametersNotifier: paramsNotifier,
		})
		require.NoError(t, holderErr)
		paramsNotifier.RegisterNotifyHandler(metrics)

		checkMetrics := func(want config.ChainParametersByEpochConfig) {
			require.Equal(t, want, holder.CurrentChainParameters())
			require.Equal(t, want, paramsNotifier.CurrentChainParameters())
			got, err := status.StatusMetricsMapWithoutP2P()
			require.NoError(t, err)
			require.Equal(t, uint64(want.RoundsPerEpoch), got[common.MetricRoundsPerEpoch])
			require.Equal(t, want.RoundDuration, got[common.MetricRoundDuration])
			require.Equal(t, uint64(want.ShardConsensusGroupSize), got[common.MetricShardConsensusGroupSize])
			require.Equal(t, uint64(want.MetachainConsensusGroupSize), got[common.MetricMetaConsensusGroupSize])
			require.Equal(t, uint64(want.ShardMinNumNodes), got[common.MetricNumNodesPerShard])
			require.Equal(t, uint64(want.MetachainMinNumNodes), got[common.MetricNumMetachainNodes])
			t.Logf("ordinary metrics notification: profile epoch=%d, rounds=%d, round duration=%d",
				want.EnableEpoch, want.RoundsPerEpoch, want.RoundDuration)
		}
		checkMetrics(params[0])
		for _, epoch := range []uint32{1, 2, 3} {
			// Publish only the ordinary component notification, not a block
			// to any node. Epoch 3 retains the configured epoch-2 row.
			events.NotifyAll(&block.MetaBlock{Epoch: epoch})
			index := min(epoch, 2)
			checkMetrics(params[index])
		}
		require.Equal(t, uint64(6000), params[0].RoundDuration)
		require.Equal(t, uint64(6000), params[1].RoundDuration)
		require.Equal(t, uint64(600), params[2].RoundDuration)
		return nil
	}
	require.NoError(t, app.Run([]string{"ordinary-epoch-metrics", "--config", path}))
	require.Equal(t, 1, invocations)
	after, err := os.ReadFile(path)
	require.NoError(t, err)
	require.Equal(t, raw, after)
}
