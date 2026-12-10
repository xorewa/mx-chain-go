package enablers_test

import (
	"testing"

	"github.com/multiversx/mx-chain-core-go/core"
	"github.com/multiversx/mx-chain-core-go/data/block"
	"github.com/multiversx/mx-chain-go/common"
	"github.com/multiversx/mx-chain-go/common/enablers"
	"github.com/multiversx/mx-chain-go/common/forking"
	"github.com/stretchr/testify/require"
)

func TestQualR41SP266OrdinaryLiquidityIndependentEpochs(t *testing.T) {
	cfg, err := common.LoadEpochConfig("../../cmd/node/config/enableEpochs.toml")
	require.NoError(t, err)
	// TEST ONLY distinct epochs, not selected runtime configuration.
	cfg.EnableEpochs.OptimizeNFTStoreEnableEpoch = 2
	cfg.EnableEpochs.ESDTMetadataContinuousCleanupEnableEpoch = 4
	cfg.EnableEpochs.FixOldTokenLiquidityEnableEpoch = 6
	notifier := forking.NewGenericEpochNotifier()
	t.Cleanup(notifier.UnRegisterAll)
	handler, err := enablers.NewEnableEpochsHandler(cfg.EnableEpochs, notifier)
	require.NoError(t, err)
	flags := map[core.EnableEpochFlag]uint32{
		common.SaveToSystemAccountFlag:  2,
		common.SendAlwaysFlag:           4,
		common.FixOldTokenLiquidityFlag: 6,
	}
	for current := uint32(0); current <= 7; current++ {
		notifier.CheckEpoch(&block.Header{Epoch: current})
		require.Equal(t, current, handler.GetCurrentEpoch())
		for flag, activation := range flags {
			require.True(t, handler.IsFlagDefined(flag))
			require.Equal(t, activation, handler.GetActivationEpoch(flag))
			require.Equal(t, current >= activation, handler.IsFlagEnabled(flag), "%s at %d", flag, current)
			for historical := uint32(0); historical <= current; historical++ {
				require.Equal(t, historical >= activation, handler.IsFlagEnabledInEpoch(flag, historical), "%s at %d queried at %d", flag, historical, current)
			}
		}
	}
}
