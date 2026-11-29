package common_test

import (
	"testing"
	"time"

	"github.com/multiversx/mx-chain-core-go/core"
	"github.com/multiversx/mx-chain-go/common"
	"github.com/multiversx/mx-chain-go/testscommon/enableEpochsHandlerMock"
	"github.com/stretchr/testify/require"
)

// A literal UTC instant has an exact ordinary legacy seconds representation
// and an exact millisecond representation; neither depends on the wall clock.
func TestQualSP218Z2OrdinaryCalendarUnits(t *testing.T) {
	t.Parallel()
	const seconds = int64(1700000000)
	want := time.Unix(seconds, 0)
	for _, enabled := range []bool{false, true} {
		handler := &enableEpochsHandlerMock.EnableEpochsHandlerStub{
			IsFlagEnabledInEpochCalled: func(flag core.EnableEpochFlag, epoch uint32) bool {
				return enabled && flag == common.SupernovaFlag
			},
		}
		expected := seconds
		if enabled {
			expected *= 1000
		}
		require.Equal(t, expected, common.GetGenesisUnixTimestampFromStartTime(want, handler))
		require.True(t, want.Equal(common.GetGenesisStartTimeFromUnixTimestamp(seconds, handler)))
	}
}
