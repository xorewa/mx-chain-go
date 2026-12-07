package core

import (
	"errors"
	"testing"
	"time"

	nativeCore "github.com/multiversx/mx-chain-core-go/core"
	"github.com/multiversx/mx-chain-go/common"
	"github.com/multiversx/mx-chain-go/config"
	chainParametersMocks "github.com/multiversx/mx-chain-go/testscommon/chainParameters"
	"github.com/multiversx/mx-chain-go/testscommon/enableEpochsHandlerMock"
	"github.com/stretchr/testify/require"
)

// A detached ordinary parameter provider proves that the forwarding seam
// keeps the private selector's success and unavailable-provider outcomes.
// No config admission, startup, network, state or role execution is involved.
func TestQualF3SP219DetachedRoundSelectorForwarding(t *testing.T) {
	epochs := &enableEpochsHandlerMock.EnableEpochsHandlerStub{
		GetActivationEpochCalled: func(flag nativeCore.EnableEpochFlag) uint32 {
			require.Equal(t, common.SupernovaFlag, flag)
			return 2
		},
	}
	t.Run("ordinary_duration", func(t *testing.T) {
		calls := 0
		provider := &chainParametersMocks.ChainParametersHandlerStub{
			ChainParametersForEpochCalled: func(epoch uint32) (config.ChainParametersByEpochConfig, error) {
				calls++
				require.Equal(t, uint32(2), epoch)
				return config.ChainParametersByEpochConfig{RoundDuration: 600}, nil
			},
		}
		direct, err := getSupernovaRoundDuration(epochs, provider)
		require.NoError(t, err)
		forwarded, err := ConfiguredSupernovaRoundDuration(epochs, provider)
		require.NoError(t, err)
		require.Equal(t, 600*time.Millisecond, direct)
		require.Equal(t, direct, forwarded)
		require.Equal(t, 2, calls)
	})
	t.Run("ordinary_provider_unavailable", func(t *testing.T) {
		unavailable := errors.New("detached ordinary parameter provider unavailable")
		calls := 0
		provider := &chainParametersMocks.ChainParametersHandlerStub{
			ChainParametersForEpochCalled: func(epoch uint32) (config.ChainParametersByEpochConfig, error) {
				calls++
				require.Equal(t, uint32(2), epoch)
				return config.ChainParametersByEpochConfig{}, unavailable
			},
		}
		direct, err := getSupernovaRoundDuration(epochs, provider)
		require.Equal(t, unavailable, err)
		forwarded, err := ConfiguredSupernovaRoundDuration(epochs, provider)
		require.Equal(t, unavailable, err)
		require.Zero(t, direct)
		require.Equal(t, direct, forwarded)
		require.Equal(t, 2, calls)
	})
}
