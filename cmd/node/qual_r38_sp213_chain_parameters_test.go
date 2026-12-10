package main

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/multiversx/mx-chain-go/common"
	"github.com/multiversx/mx-chain-go/common/chainparametersnotifier"
	"github.com/multiversx/mx-chain-go/config"
	"github.com/multiversx/mx-chain-go/epochStart/notifier"
	"github.com/multiversx/mx-chain-go/sharding"
	"github.com/stretchr/testify/require"
)

// Ordinary local file fixture, not selected deployment values or runtime
// evidence. Exercise the native TOML reader and chain-parameter owner together.
func TestQualR38SP213OrdinaryChainParametersReadback(t *testing.T) {
	const table = `[GeneralSettings]
ChainParametersByEpoch = [
 { EnableEpoch = 0, RoundDuration = 6000, RoundsPerEpoch = 200, MinRoundsBetweenEpochs = 20, ShardConsensusGroupSize = 2, ShardMinNumNodes = 3, MetachainConsensusGroupSize = 1, MetachainMinNumNodes = 2, Hysteresis = 0.125, Adaptivity = false, Offset = 0 },
 { EnableEpoch = 3, RoundDuration = 4000, RoundsPerEpoch = 300, MinRoundsBetweenEpochs = 30, ShardConsensusGroupSize = 3, ShardMinNumNodes = 4, MetachainConsensusGroupSize = 2, MetachainMinNumNodes = 3, Hysteresis = 0.25, Adaptivity = false, Offset = 0 }
]
`
	first := config.ChainParametersByEpochConfig{
		EnableEpoch: 0, RoundDuration: 6000, RoundsPerEpoch: 200, MinRoundsBetweenEpochs: 20,
		ShardConsensusGroupSize: 2, ShardMinNumNodes: 3, MetachainConsensusGroupSize: 1, MetachainMinNumNodes: 2,
		Hysteresis: 0.125,
	}
	second := config.ChainParametersByEpochConfig{
		EnableEpoch: 3, RoundDuration: 4000, RoundsPerEpoch: 300, MinRoundsBetweenEpochs: 30,
		ShardConsensusGroupSize: 3, ShardMinNumNodes: 4, MetachainConsensusGroupSize: 2, MetachainMinNumNodes: 3,
		Hysteresis: 0.25,
	}
	for _, name := range []string{"config_validator.toml", "config_observer.toml"} {
		t.Run(name, func(t *testing.T) {
			path := filepath.Join(t.TempDir(), name)
			require.NoError(t, os.WriteFile(path, []byte(table), 0600))
			for i := 0; i < 2; i++ {
				cfg, err := common.LoadMainConfig(path)
				require.NoError(t, err)
				require.Equal(t, []config.ChainParametersByEpochConfig{first, second}, cfg.GeneralSettings.ChainParametersByEpoch)
				published := chainparametersnotifier.NewChainParametersNotifier()
				holder, err := sharding.NewChainParametersHolder(sharding.ArgsChainParametersHolder{
					ChainParameters:         cfg.GeneralSettings.ChainParametersByEpoch,
					EpochStartEventNotifier: notifier.NewEpochStartSubscriptionHandler(),
					ChainParametersNotifier: published,
				})
				require.NoError(t, err)
				require.Equal(t, first, holder.CurrentChainParameters())
				require.Equal(t, first, published.CurrentChainParameters())
				for _, sample := range []struct {
					epoch uint32
					want  config.ChainParametersByEpochConfig
				}{{0, first}, {2, first}, {3, second}, {4, second}} {
					got, err := holder.ChainParametersForEpoch(sample.epoch)
					require.NoError(t, err)
					require.Equal(t, sample.want, got)
				}
				require.Equal(t, first, holder.CurrentChainParameters())
				require.Equal(t, first, published.CurrentChainParameters())
				require.Equal(t, []config.ChainParametersByEpochConfig{first, second}, cfg.GeneralSettings.ChainParametersByEpoch)
				raw, err := os.ReadFile(path)
				require.NoError(t, err)
				require.Equal(t, []byte(table), raw)
			}
		})
	}
}
