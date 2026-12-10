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

// Read the current candidate's actual tracked epoch template through the
// native parser and notifier. The epoch coordinates are TEST ONLY metadata,
// not a running localnet, admitted configuration or execution.
func TestQualSP266OrdinaryLiquidityActivationTemplate(t *testing.T) {
	cfg, err := common.LoadEpochConfig("../../cmd/node/config/enableEpochs.toml")
	require.NoError(t, err)
	require.Equal(t, uint32(1), cfg.EnableEpochs.OptimizeNFTStoreEnableEpoch)
	require.Equal(t, uint32(1), cfg.EnableEpochs.ESDTMetadataContinuousCleanupEnableEpoch)
	require.Equal(t, uint32(1), cfg.EnableEpochs.FixOldTokenLiquidityEnableEpoch)

	notifier := forking.NewGenericEpochNotifier()
	t.Cleanup(notifier.UnRegisterAll)
	owner, err := enablers.NewEnableEpochsHandler(cfg.EnableEpochs, notifier)
	require.NoError(t, err)
	flags := []core.EnableEpochFlag{
		common.SaveToSystemAccountFlag, common.SendAlwaysFlag, common.FixOldTokenLiquidityFlag,
	}
	for _, epoch := range []uint32{0, 1, 2, 3} {
		notifier.CheckEpoch(&block.Header{Epoch: epoch})
		require.Equal(t, epoch, owner.GetCurrentEpoch())
		for _, flag := range flags {
			require.True(t, owner.IsFlagDefined(flag), string(flag))
			require.Equal(t, uint32(1), owner.GetActivationEpoch(flag), string(flag))
			require.Equal(t, epoch >= 1, owner.IsFlagEnabled(flag), string(flag))
			require.Equal(t, epoch >= 1, owner.IsFlagEnabledInEpoch(flag, epoch), string(flag))
		}
	}
}
