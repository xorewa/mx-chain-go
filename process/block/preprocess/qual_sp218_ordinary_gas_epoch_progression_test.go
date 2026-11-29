package preprocess

import (
	"testing"

	"github.com/multiversx/mx-chain-core-go/core"
	"github.com/multiversx/mx-chain-go/common"
	"github.com/multiversx/mx-chain-go/testscommon"
	"github.com/multiversx/mx-chain-go/testscommon/enableEpochsHandlerMock"
	"github.com/stretchr/testify/require"
)

// The ordinary fee-limit calendar must keep the old epoch until the configured
// round, then follow later epoch notifications without re-reading the factor.
func TestQualSP218OrdinaryGasEpochProgression(t *testing.T) {
	fee := feeHandlerMock()
	readFactor := 0
	fee.BlockCapacityOverestimationFactorCalled = func() uint64 {
		readFactor++
		return 3
	}
	state, err := newGasEpochState(fee, &enableEpochsHandlerMock.EnableEpochsHandlerStub{
		IsFlagEnabledInEpochCalled: func(flag core.EnableEpochFlag, epoch uint32) bool {
			require.Equal(t, common.SupernovaFlag, flag)
			return epoch >= 10
		},
	}, &testscommon.EnableRoundsHandlerStub{
		IsFlagEnabledInRoundCalled: func(flag common.EnableRoundFlag, round uint64) bool {
			require.Equal(t, common.SupernovaRoundFlag, flag)
			return round >= 20
		},
	})
	require.NoError(t, err)
	check := func(epoch uint32, factor uint64, reads int) {
		t.Helper()
		gotEpoch, gotFactor := state.GetEpochForLimitsAndOverEstimationFactor()
		require.Equal(t, epoch, gotEpoch)
		require.Equal(t, factor, gotFactor)
		require.Equal(t, reads, readFactor)
	}
	check(0, noOverestimationFactor, 0)
	state.EpochConfirmed(9)
	check(9, noOverestimationFactor, 0)
	state.RoundConfirmed(19)
	check(9, noOverestimationFactor, 0)
	state.EpochConfirmed(10)
	check(9, noOverestimationFactor, 0)
	state.RoundConfirmed(20)
	check(10, 3, 1)
	state.EpochConfirmed(11)
	check(11, 3, 1)
	state.RoundConfirmed(21)
	check(11, 3, 1)
}
