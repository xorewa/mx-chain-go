package sharding_test

import (
	"fmt"
	"testing"

	"github.com/multiversx/mx-chain-core-go/data/block"
	"github.com/multiversx/mx-chain-go/common"
	"github.com/multiversx/mx-chain-go/common/chainparametersnotifier"
	"github.com/multiversx/mx-chain-go/config"
	"github.com/multiversx/mx-chain-go/epochStart/notifier"
	"github.com/multiversx/mx-chain-go/sharding"
	"github.com/stretchr/testify/require"
)

// Exercise the actual shipped round/chain configuration in its native
// parameter holder and confirmed-epoch notification owner. Only metadata is
// delivered to the isolated holder; no startup, network or block execution.
func TestQualSP219Z7ShippedOrdinaryChainParameters(t *testing.T) {
	cfg, err := common.LoadMainConfig("../cmd/node/config/config.toml")
	require.NoError(t, err)
	loaded := cfg.GeneralSettings.ChainParametersByEpoch
	require.Len(t, loaded, 3)
	initial := append([]config.ChainParametersByEpochConfig(nil), loaded...)
	for i, expected := range []struct {
		epoch, duration, perEpoch uint64
	}{{0, 6000, 200}, {1, 6000, 200}, {2, 600, 2000}} {
		require.EqualValues(t, expected.epoch, initial[i].EnableEpoch)
		require.EqualValues(t, expected.duration, initial[i].RoundDuration)
		require.EqualValues(t, expected.perEpoch, initial[i].RoundsPerEpoch)
	}
	events := notifier.NewEpochStartSubscriptionHandler()
	current := chainparametersnotifier.NewChainParametersNotifier()
	t.Cleanup(current.UnRegisterAll)
	holder, err := sharding.NewChainParametersHolder(sharding.ArgsChainParametersHolder{EpochStartEventNotifier: events, ChainParameters: loaded, ChainParametersNotifier: current})
	require.NoError(t, err)
	t.Cleanup(func() { events.UnregisterHandler(holder) })
	require.Equal(t, initial[0], current.CurrentChainParameters())
	for _, epoch := range []uint32{0, 1, 2, 3} {
		t.Run(fmt.Sprintf("epoch_%d", epoch), func(t *testing.T) {
			index := int(epoch)
			if index >= len(initial) {
				index = len(initial) - 1
			}
			want := initial[index]
			selected, err := holder.ChainParametersForEpoch(epoch)
			require.NoError(t, err)
			require.Equal(t, want, selected)
			events.NotifyAll(&block.Header{Epoch: epoch})
			require.Equal(t, want, holder.CurrentChainParameters())
			require.Equal(t, want, current.CurrentChainParameters())
			require.Equal(t, initial, cfg.GeneralSettings.ChainParametersByEpoch, "loaded source object unchanged")
		})
	}
}
