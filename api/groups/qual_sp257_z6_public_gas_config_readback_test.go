package groups_test

import (
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"sync"
	"testing"

	"github.com/multiversx/mx-chain-go/api/groups"
	"github.com/multiversx/mx-chain-go/api/shared"
	"github.com/multiversx/mx-chain-go/common"
	"github.com/multiversx/mx-chain-go/common/forking"
	"github.com/multiversx/mx-chain-go/config"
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

// Existing ordinary public gas configuration is the currently selected native
// schedule. The positive local fixture uses the actual notifier, resolver,
// facade and installed handler, with no network listener or DRWA interpretation.
func TestQualSP257Z6PublicGasConfigReadback(t *testing.T) {
	dir := t.TempDir()
	for _, x := range []struct {
		name        string
		built, meta uint64
	}{{"initial.toml", 31, 41}, {"next.toml", 47, 59}} {
		body := fmt.Sprintf("[BuiltInCost]\nSyntheticBuiltin = %d\n[MetaChainSystemSCsCost]\nSyntheticSystem = %d\n[BaseOperationCost]\nSyntheticInternal = 7\n", x.built, x.meta)
		require.NoError(t, os.WriteFile(filepath.Join(dir, x.name), []byte(body), 0600))
	}
	notifier, err := forking.NewGasScheduleNotifier(forking.ArgsNewGasScheduleNotifier{
		ConfigDir: dir, EpochNotifier: forking.NewGenericEpochNotifier(), WasmVMChangeLocker: &sync.RWMutex{},
		GasScheduleConfig: config.GasScheduleConfig{GasScheduleByEpochs: []config.GasScheduleByEpochs{
			{StartEpoch: 0, FileName: "initial.toml"}, {StartEpoch: 2, FileName: "next.toml"},
		}},
	})
	require.NoError(t, err)
	resolver, err := external.NewNodeApiResolver(external.ArgNodeApiResolver{
		SCQueryService: &nodeMock.SCQueryServiceStub{}, StatusMetricsHandler: &testscommon.StatusMetricsStub{},
		APITransactionEvaluator: &nodeMock.TransactionCostEstimatorMock{}, TotalStakedValueHandler: &nodeMock.StakeValuesProcessorStub{},
		DirectStakedListHandler: &nodeMock.DirectStakedListProcessorStub{}, DelegatedListHandler: &nodeMock.DelegatedListProcessorStub{},
		APIBlockHandler: &nodeMock.BlockAPIHandlerStub{}, APITransactionHandler: &nodeMock.TransactionAPIHandlerStub{},
		APIInternalBlockHandler: &nodeMock.InternalBlockApiHandlerStub{}, GenesisNodesSetupHandler: &genesisMocks.NodesSetupStub{},
		ValidatorPubKeyConverter: &testscommon.PubkeyConverterMock{}, AccountsParser: &genesisMocks.AccountsParserStub{},
		GasScheduleNotifier: notifier, ManagedPeersMonitor: &testscommon.ManagedPeersMonitorStub{}, NodesCoordinator: &shardingMocks.NodesCoordinatorStub{},
	})
	require.NoError(t, err)
	routes := getNetworkRoutesConfig()
	f, err := facade.NewNodeFacade(facade.ArgNodeFacade{Node: &facadeMock.NodeStub{}, ApiResolver: resolver,
		ApiRoutesConfig: routes, AccountsStateAPI: &stateMock.AccountsStub{}, Blockchain: &testscommon.ChainHandlerStub{}})
	require.NoError(t, err)
	g, err := groups.NewNetworkGroup(f)
	require.NoError(t, err)
	ws := startWebServer(g, "network", routes)
	read := func(built, meta uint64) {
		t.Helper()
		resp := httptest.NewRecorder()
		ws.ServeHTTP(resp, httptest.NewRequest(http.MethodGet, "/network/gas-configs", nil))
		require.Equal(t, http.StatusOK, resp.Code)
		want := fmt.Sprintf(`{"data":{"gasConfigs":{"builtInCost":{"SyntheticBuiltin":%d},"metaSystemSCCost":{"SyntheticSystem":%d}}},"error":"","code":"%s"}`, built, meta, shared.ReturnCodeSuccess)
		require.JSONEq(t, want, resp.Body.String())
		// Keep the ordinary wire representation, not just its decoded meaning.
		require.Equal(t, want, resp.Body.String())
		t.Logf("ORDINARY-GAS %s", resp.Body.String())
	}
	read(31, 41)
	old := resolver.GetGasConfigs()
	notifier.EpochConfirmed(1, 0)
	read(31, 41)
	notifier.EpochConfirmed(2, 0)
	read(47, 59)
	require.Equal(t, uint64(31), old[common.BuiltInCost]["SyntheticBuiltin"])
	require.Equal(t, uint64(41), old[common.MetaChainSystemSCsCost]["SyntheticSystem"])
	// Resolver returns a detached ordinary copy, not mutable scheduler state.
	latest := resolver.GetGasConfigs()
	latest[common.BuiltInCost]["SyntheticBuiltin"] = 100
	delete(latest, common.MetaChainSystemSCsCost)
	read(47, 59)
}
