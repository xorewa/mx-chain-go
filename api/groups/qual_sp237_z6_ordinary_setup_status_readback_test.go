package groups_test

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strconv"
	"testing"

	"github.com/multiversx/mx-chain-go/api/groups"
	"github.com/multiversx/mx-chain-go/common"
	"github.com/multiversx/mx-chain-go/facade"
	facadeMock "github.com/multiversx/mx-chain-go/facade/mock"
	"github.com/multiversx/mx-chain-go/node/external"
	nodeMock "github.com/multiversx/mx-chain-go/node/mock"
	"github.com/multiversx/mx-chain-go/testscommon"
	"github.com/multiversx/mx-chain-go/testscommon/genesisMocks"
	"github.com/multiversx/mx-chain-go/testscommon/shardingMocks"
	stateMock "github.com/multiversx/mx-chain-go/testscommon/state"
	"github.com/stretchr/testify/require"
)

// Ordinary status and configuration display. Submitted metrics are detached
// local observations, not canonical block evidence or DRWA setup readiness.
func TestQualSP237Z6OrdinarySetupStatusReadback(t *testing.T) {
	metrics := createNetworkStatusMetrics()
	metrics.SetUInt64Value(common.MetricNumShardsWithoutMetachain, 3)
	metrics.SetUInt64Value(common.MetricRoundDuration, 6000)
	metrics.SetUInt64Value(common.MetricRoundsPerEpoch, 300)
	metrics.SetStringValue(common.MetricChainId, "ordinary-fixture")
	metrics.SetUInt64Value(common.MetricEpochNumber, 3)
	metrics.SetUInt64Value(common.MetricNonceAtEpochStart, 80)
	metrics.SetUInt64Value(common.MetricRoundAtEpochStart, 100)

	resolver, err := external.NewNodeApiResolver(external.ArgNodeApiResolver{
		SCQueryService: &nodeMock.SCQueryServiceStub{}, StatusMetricsHandler: metrics,
		APITransactionEvaluator: &nodeMock.TransactionCostEstimatorMock{}, TotalStakedValueHandler: &nodeMock.StakeValuesProcessorStub{},
		DirectStakedListHandler: &nodeMock.DirectStakedListProcessorStub{}, DelegatedListHandler: &nodeMock.DelegatedListProcessorStub{},
		APIBlockHandler: &nodeMock.BlockAPIHandlerStub{}, APITransactionHandler: &nodeMock.TransactionAPIHandlerStub{},
		APIInternalBlockHandler: &nodeMock.InternalBlockApiHandlerStub{}, GenesisNodesSetupHandler: &genesisMocks.NodesSetupStub{},
		ValidatorPubKeyConverter: &testscommon.PubkeyConverterMock{}, AccountsParser: &genesisMocks.AccountsParserStub{},
		GasScheduleNotifier: &testscommon.GasScheduleNotifierMock{}, ManagedPeersMonitor: &testscommon.ManagedPeersMonitorStub{},
		NodesCoordinator: &shardingMocks.NodesCoordinatorStub{},
	})
	require.NoError(t, err)
	routes := getNetworkRoutesConfig()
	f, err := facade.NewNodeFacade(facade.ArgNodeFacade{Node: &facadeMock.NodeStub{}, ApiResolver: resolver,
		ApiRoutesConfig: routes, AccountsStateAPI: &stateMock.AccountsStub{}, Blockchain: &testscommon.ChainHandlerStub{}})
	require.NoError(t, err)
	g, err := groups.NewNetworkGroup(f)
	require.NoError(t, err)
	ws := startWebServer(g, "network", routes)

	read := func(path, field string) map[string]json.RawMessage {
		t.Helper()
		response := httptest.NewRecorder()
		ws.ServeHTTP(response, httptest.NewRequest(http.MethodGet, path, nil))
		require.Equal(t, http.StatusOK, response.Code)
		var envelope struct {
			Code  string                                `json:"code"`
			Error string                                `json:"error"`
			Data  map[string]map[string]json.RawMessage `json:"data"`
		}
		require.NoError(t, json.Unmarshal(response.Body.Bytes(), &envelope))
		require.Equal(t, "successful", envelope.Code)
		require.Empty(t, envelope.Error)
		require.Contains(t, envelope.Data, field)
		return envelope.Data[field]
	}
	checkNumbers := func(actual map[string]json.RawMessage, want map[string]uint64) {
		t.Helper()
		for key, value := range want {
			require.Contains(t, actual, key)
			require.Equal(t, strconv.FormatUint(value, 10), string(actual[key]), key)
		}
	}
	cfg := read("/network/config", "config")
	checkNumbers(cfg, map[string]uint64{common.MetricNumShardsWithoutMetachain: 3, common.MetricRoundDuration: 6000, common.MetricRoundsPerEpoch: 300})
	require.JSONEq(t, `"ordinary-fixture"`, string(cfg[common.MetricChainId]))

	for _, snapshot := range []struct {
		nonce, last, final, round, next, seconds, millis, passedNonces, passedRounds uint64
		crossCheck                                                                   string
	}{
		{90, 89, 88, 120, 91, 314, 314159, 10, 20, "shard-a:90"},
		{95, 94, 93, 125, 96, 344, 344159, 15, 25, "shard-a:95"},
	} {
		metrics.SetUInt64Value(common.MetricNonce, snapshot.nonce)
		metrics.SetUInt64Value(common.MetricLastExecutedNonce, snapshot.last)
		metrics.SetUInt64Value(common.MetricHighestFinalBlock, snapshot.final)
		metrics.SetUInt64Value(common.MetricCurrentRound, snapshot.round)
		metrics.SetUInt64Value(common.MetricProposedNonce, snapshot.next)
		metrics.SetUInt64Value(common.MetricBlockTimestamp, snapshot.seconds)
		metrics.SetUInt64Value(common.MetricBlockTimestampMs, snapshot.millis)
		metrics.SetStringValue(common.MetricCrossCheckBlockHeight, snapshot.crossCheck)
		status := read("/network/status", "status")
		checkNumbers(status, map[string]uint64{
			common.MetricNonce: snapshot.nonce, common.MetricLastExecutedNonce: snapshot.last,
			common.MetricHighestFinalBlock: snapshot.final, common.MetricCurrentRound: snapshot.round,
			common.MetricProposedNonce: snapshot.next, common.MetricBlockTimestamp: snapshot.seconds,
			common.MetricBlockTimestampMs: snapshot.millis, common.MetricNonceAtEpochStart: 80,
			common.MetricRoundAtEpochStart: 100, common.MetricEpochNumber: 3,
			common.MetricRoundsPerEpoch: 300, common.MetricNoncesPassedInCurrentEpoch: snapshot.passedNonces,
			common.MetricRoundsPassedInCurrentEpoch: snapshot.passedRounds,
		})
		require.JSONEq(t, strconv.Quote(snapshot.crossCheck), string(status[common.MetricCrossCheckBlockHeight]))
		require.Equal(t, cfg, read("/network/config", "config"))
	}
}
