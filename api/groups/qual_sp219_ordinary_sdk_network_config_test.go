package groups_test

import (
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"

	"github.com/multiversx/mx-chain-go/api/groups"
	"github.com/multiversx/mx-chain-go/api/mock"
	"github.com/multiversx/mx-chain-go/common"
	"github.com/multiversx/mx-chain-go/node/external"
	"github.com/stretchr/testify/require"
)

// W01 source-to-client fixture: use the exact synthetic values of the
// existing upstream TestStatusMetrics_NetworkConfig in the actual native
// status owner and native API route. The fixed response is used by the
// detached ordinary SDK consumers, without opening a listener.
func TestQualSP219OrdinarySDKNetworkConfigFixture(t *testing.T) {
	t.Parallel()

	metrics := createNetworkStatusMetrics()
	for key, value := range map[string]uint64{
		common.MetricNumShardsWithoutMetachain: 1,
		common.MetricNumNodesPerShard:          100,
		common.MetricNumMetachainNodes:         50,
		common.MetricShardConsensusGroupSize:   20,
		common.MetricMetaConsensusGroupSize:    25,
		common.MetricMinGasPrice:               1000,
		common.MetricMinGasLimit:               50000,
		common.MetricExtraGasLimitGuardedTx:    50000,
		common.MetricExtraGasLimitRelayedTx:    50000,
		common.MetricGasPerDataByte:            1500,
		common.MetricMaxGasPerTransaction:      15000,
		common.MetricRoundDuration:             5000,
		common.MetricStartTime:                 9999,
		common.MetricDenomination:              18,
		common.MetricMinTransactionVersion:     2,
		common.MetricRoundsPerEpoch:            144,
		common.MetricUnBondPeriod:              150,
		common.MetricUnBondPeriodSupernova:     1500,
		common.MetricUnBondPeriodInEpochs:      7,
	} {
		metrics.SetUInt64Value(key, value)
	}
	for key, value := range map[string]string{
		common.MetricRewardsTopUpGradientPoint: "12345",
		common.MetricChainId:                   "local-id",
		common.MetricLatestTagSoftwareVersion:  "version1.0",
		common.MetricTopUpFactor:               "12.134",
		common.MetricGasPriceModifier:          "0.5",
		common.MetricAdaptivity:                "true",
		common.MetricHysteresis:                "0.000000",
	} {
		metrics.SetStringValue(key, value)
	}

	facade := &mock.FacadeStub{
		StatusMetricsHandler: func() external.StatusMetricsHandler { return metrics },
	}
	group, err := groups.NewNetworkGroup(facade)
	require.NoError(t, err)
	router := startWebServer(group, "network", getNetworkRoutesConfig())
	recorder := httptest.NewRecorder()
	router.ServeHTTP(recorder, httptest.NewRequest(http.MethodGet, "/network/config", nil))
	require.Equal(t, http.StatusOK, recorder.Code)
	want, err := os.ReadFile(filepath.Join("..", "..", "testscommon", "testdata", "drwa", "sp219", "ordinary_network_config.json"))
	require.NoError(t, err)
	require.JSONEq(t, string(want), recorder.Body.String())
}
