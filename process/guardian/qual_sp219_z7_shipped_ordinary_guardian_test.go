package guardian

import (
	"testing"

	"github.com/multiversx/mx-chain-core-go/data/block"
	marshalFactory "github.com/multiversx/mx-chain-core-go/marshal/factory"
	"github.com/multiversx/mx-chain-go/common"
	"github.com/multiversx/mx-chain-go/common/forking"
	"github.com/stretchr/testify/require"
)

// Confirm the ordinary configuration is retained by its native consumer.
// No account, state mutation or transaction is involved.
func TestQualSP219Z7ShippedOrdinaryGuardianConfiguration(t *testing.T) {
	cfg, err := common.LoadMainConfig("../../cmd/node/config/config.toml")
	require.NoError(t, err)
	require.Equal(t, "gogo protobuf", cfg.Marshalizer.Type)
	require.Equal(t, uint32(2), cfg.GeneralSettings.SetGuardianEpochsDelay)
	marshaller, err := marshalFactory.NewMarshalizer(cfg.Marshalizer.Type)
	require.NoError(t, err)
	epochs := forking.NewGenericEpochNotifier()
	t.Cleanup(epochs.UnRegisterAll)
	handler, err := NewGuardedAccount(marshaller, epochs, cfg.GeneralSettings.SetGuardianEpochsDelay)
	require.NoError(t, err)
	require.Equal(t, cfg.GeneralSettings.SetGuardianEpochsDelay, handler.guardianActivationEpochsDelay)
	for _, epoch := range []uint32{0, 1, 2, 3} {
		epochs.CheckEpoch(&block.Header{Epoch: epoch})
		handler.mutEpoch.RLock()
		current := handler.currentEpoch
		handler.mutEpoch.RUnlock()
		require.Equal(t, epoch, current)
		require.Equal(t, cfg.GeneralSettings.SetGuardianEpochsDelay, handler.guardianActivationEpochsDelay)
	}
}
