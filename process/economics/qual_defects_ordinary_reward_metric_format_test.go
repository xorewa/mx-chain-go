package economics

import (
	"math/big"
	"testing"

	"github.com/multiversx/mx-chain-go/common"
	statusMock "github.com/multiversx/mx-chain-go/testscommon/statusHandler"
	"github.com/stretchr/testify/require"
)

// Detached metric formatting only: configured decimal display values, no
// transaction, reward distribution, runtime epoch notification or state.
func TestQualDefectsOrdinaryRewardMetricFormat(t *testing.T) {
	first, ok := new(big.Int).SetString("9007199254740997", 10)
	require.True(t, ok)
	second, ok := new(big.Int).SetString("18446744073709551617", 10)
	require.True(t, ok)
	type metric struct{ key, value string }
	var got []metric
	formatter := &rewardsConfigHandler{
		rewardsConfigSettings: []*rewardsConfig{
			{rewardsSettingEpoch: 0, leaderPercentage: 0.125, topUpGradientPoint: first, topUpFactor: 0.25},
			{rewardsSettingEpoch: 4, leaderPercentage: 0.0625, topUpGradientPoint: second, topUpFactor: 0.375},
		},
		statusHandler: &statusMock.AppStatusHandlerStub{SetStringValueHandler: func(key, value string) {
			got = append(got, metric{key, value})
		}},
	}
	for _, tc := range []struct {
		epoch                 uint32
		leader, point, factor string
	}{
		{3, "0.125000", "9007199254740997", "0.250000"},
		{4, "0.125000", "9007199254740997", "0.250000"},
		{5, "0.062500", "18446744073709551617", "0.375000"},
	} {
		got = nil
		formatter.updateRewardsConfigMetrics(tc.epoch)
		require.Equal(t, []metric{
			{common.MetricLeaderPercentage, tc.leader},
			{common.MetricRewardsTopUpGradientPoint, tc.point},
			{common.MetricTopUpFactor, tc.factor},
		}, got)
	}
}
