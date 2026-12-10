package enablers_test

import (
	"os"
	"path/filepath"
	"strconv"
	"testing"

	"github.com/multiversx/mx-chain-core-go/core"
	"github.com/multiversx/mx-chain-go/common"
	"github.com/multiversx/mx-chain-go/common/enablers"
	"github.com/multiversx/mx-chain-go/statusHandler"
	"github.com/multiversx/mx-chain-go/testscommon/epochNotifier"
	"github.com/pelletier/go-toml"
	"github.com/stretchr/testify/require"
)

// E05 stock-source readback only: no selected role configuration, admission,
// transaction, network, or live activation is constructed by this test.
func TestQualFresh10SP210StockE05Metrics(t *testing.T) {
	dir := "../../cmd/node/config"
	ep, rp := filepath.Join(dir, "enableEpochs.toml"), filepath.Join(dir, "enableRounds.toml")
	epochBytes, err := os.ReadFile(ep)
	require.NoError(t, err)
	roundBytes, err := os.ReadFile(rp)
	require.NoError(t, err)
	rawEpoch, err := toml.LoadBytes(epochBytes)
	require.NoError(t, err)
	rawRound, err := toml.LoadBytes(roundBytes)
	require.NoError(t, err)
	ec, err := common.LoadEpochConfig(ep)
	require.NoError(t, err)
	rc, err := common.LoadRoundConfig(rp)
	require.NoError(t, err)
	eh, err := enablers.NewEnableEpochsHandler(ec.EnableEpochs, &epochNotifier.EpochNotifierStub{})
	require.NoError(t, err)
	rh, err := enablers.NewEnableRoundsHandler(*rc, &epochNotifier.RoundNotifierStub{})
	require.NoError(t, err)
	metrics, err := statusHandler.NewStatusMetrics(eh, rh)
	require.NoError(t, err)

	for _, field := range []struct {
		name string
		flag core.EnableEpochFlag
	}{
		{"RelayedTransactionsV3EnableEpoch", common.RelayedTransactionsV3Flag},
		{"RelayedTransactionsV3FixESDTTransferEnableEpoch", common.RelayedTransactionsV3FixESDTTransferFlag},
		{"FixRelayedBaseCostEnableEpoch", common.FixRelayedBaseCostFlag},
		{"FixRelayedMoveBalanceToNonPayableSCEnableEpoch", common.FixRelayedMoveBalanceToNonPayableSCFlag},
		{"OutputRollbackOnDestContextEnableEpoch", common.OutputRollbackOnDestContextFlag},
		{"KeepReturnDataOnAsyncTransferCallbackEnableEpoch", common.KeepReturnDataOnAsyncTransferCallbackFlag},
		{"SupernovaEnableEpoch", common.SupernovaFlag},
	} {
		t.Run(field.name, func(t *testing.T) {
			encoded, ok := rawEpoch.Get("EnableEpochs." + field.name).(int64)
			require.True(t, ok)
			require.GreaterOrEqual(t, encoded, int64(0))
			require.LessOrEqual(t, encoded, int64(^uint32(0)))
			at := uint32(encoded)
			require.True(t, eh.IsFlagDefined(field.flag))
			require.Equal(t, at, eh.GetActivationEpoch(field.flag))
			value, exists := metrics.EnableEpochsMetricsV2()[field.name]
			require.True(t, exists)
			require.Equal(t, at, value)
			if at > 0 {
				require.False(t, eh.IsFlagEnabledInEpoch(field.flag, at-1))
			}
			require.True(t, eh.IsFlagEnabledInEpoch(field.flag, at))
			if at < ^uint32(0) {
				require.True(t, eh.IsFlagEnabledInEpoch(field.flag, at+1))
			}
			// A client-side alteration of the metric snapshot cannot change the
			// configuration read by another metrics consumer.
			report := metrics.EnableEpochsMetricsV2()
			delete(report, field.name)
			require.Equal(t, at, metrics.EnableEpochsMetricsV2()[field.name])
		})
	}

	for _, field := range []struct {
		name string
		flag common.EnableRoundFlag
	}{
		{"SupernovaEnableRound", common.SupernovaRoundFlag},
	} {
		t.Run(field.name, func(t *testing.T) {
			encoded, ok := rawRound.Get("RoundActivations." + field.name + ".Round").(string)
			require.True(t, ok)
			at, err := strconv.ParseUint(encoded, 10, 64)
			require.NoError(t, err)
			require.Equal(t, at, rh.GetActivationRound(field.flag))
			value, exists := metrics.EnableRoundsMetrics()[field.name]
			require.True(t, exists)
			require.Equal(t, at, value)
			report := metrics.EnableRoundsMetrics()
			delete(report, field.name)
			require.Equal(t, at, metrics.EnableRoundsMetrics()[field.name])
		})
	}
	afterEpoch, err := os.ReadFile(ep)
	require.NoError(t, err)
	require.Equal(t, epochBytes, afterEpoch)
	afterRound, err := os.ReadFile(rp)
	require.NoError(t, err)
	require.Equal(t, roundBytes, afterRound)
}
