package processing

import (
	"bytes"
	"encoding/hex"
	"encoding/json"
	"math/big"
	"net/http"
	"net/http/httptest"
	"sync"
	"testing"

	"github.com/gin-gonic/gin"
	"github.com/multiversx/mx-chain-core-go/core"
	apiData "github.com/multiversx/mx-chain-core-go/data/api"
	apiVM "github.com/multiversx/mx-chain-core-go/data/vm"
	"github.com/multiversx/mx-chain-core-go/hashing/blake2b"
	"github.com/multiversx/mx-chain-core-go/marshal"
	"github.com/multiversx/mx-chain-go/api/groups"
	apiMock "github.com/multiversx/mx-chain-go/api/mock"
	"github.com/multiversx/mx-chain-go/common"
	"github.com/multiversx/mx-chain-go/config"
	"github.com/multiversx/mx-chain-go/process"
	processFactory "github.com/multiversx/mx-chain-go/process/factory"
	"github.com/multiversx/mx-chain-go/process/factory/containers"
	processMock "github.com/multiversx/mx-chain-go/process/mock"
	"github.com/multiversx/mx-chain-go/process/smartContract"
	"github.com/multiversx/mx-chain-go/state"
	"github.com/multiversx/mx-chain-go/testscommon"
	"github.com/multiversx/mx-chain-go/testscommon/dblookupext"
	"github.com/multiversx/mx-chain-go/testscommon/economicsmocks"
	"github.com/multiversx/mx-chain-go/testscommon/integrationtests"
	storageMock "github.com/multiversx/mx-chain-go/testscommon/storage"
	vmcommon "github.com/multiversx/mx-chain-vm-common-go"
	vmBuiltins "github.com/multiversx/mx-chain-vm-common-go/builtInFunctions"
	"github.com/stretchr/testify/require"
)

// The real query service consumes a separate real store and the read-only
// classifier supplied by the installed processing-factory fixture. The test
// facade below only adapts the read-only return fields to HTTP DTOs; this is
// not an end-to-end test of API factory construction or the historical query VM.
func r24I2QueryService(t *testing.T, n *qualSP225Node) (*smartContract.SCQueryService, *state.AccountsDB, *state.AccountsDB) {
	t.Helper()
	container := containers.NewVirtualMachinesContainer()
	require.NoError(t, container.Add(processFactory.SystemVirtualMachine, n.system))
	require.NoError(t, n.hook.SetVMContainer(container))
	queryUser, queryPeer := qualSP268MetaStore(t), integrationtests.CreateInMemoryShardAccountsDB()
	classifier, tokens := n.pcf.drwaReadOnlyClassifier(queryUser, queryPeer)
	if n.owner != nil {
		require.NotNil(t, classifier)
		require.NoError(t, classifier.ValidateAccounts(queryUser, queryPeer))
	}
	factory, err := n.pcf.createVMFactoryMetaWithClassifier(queryUser, queryPeer, vmBuiltins.NewBuiltInFunctionContainer(),
		n.pcf.config.SmartContractsStorage, &testscommon.SimpleNFTStorageHandlerStub{}, &testscommon.ESDTGlobalSettingsHandlerStub{},
		&testscommon.EpochStartTriggerStub{}, nil, classifier, tokens)
	require.NoError(t, err)
	t.Cleanup(func() { _ = factory.BlockChainHookImpl().Close() })
	queryContainer, err := factory.Create()
	require.NoError(t, err)
	service, err := smartContract.NewSCQueryService(smartContract.ArgsNewSCQueryService{
		VmContainer: queryContainer, EconomicsFee: &economicsmocks.EconomicsHandlerMock{},
		BlockChainHook: factory.BlockChainHookImpl(), MainBlockChain: &testscommon.ChainHandlerStub{},
		APIBlockChain: &testscommon.ChainHandlerStub{}, WasmVMChangeLocker: &sync.RWMutex{},
		Bootstrapper: &processMock.BootstrapperStub{}, AllowExternalQueriesChan: common.GetClosedUnbufferedChannel(),
		HistoryRepository: &dblookupext.HistoryRepositoryStub{}, ShardCoordinator: testscommon.NewMultiShardsCoordinatorMock(1),
		StorageService: &storageMock.ChainStorerStub{}, Marshaller: &marshal.GogoProtoMarshalizer{},
		Hasher: blake2b.NewBlake2b(), Uint64ByteSliceConverter: &processMock.Uint64ByteSliceConverterMock{},
	})
	require.NoError(t, err)
	return service, queryUser, queryPeer
}

// Capture canonical roots and journal lengths before an observation. A
// later successful read or commit cannot mask an earlier state change.
func qualPre10I2ReadOnlyState(t *testing.T, stores ...*state.AccountsDB) func(*testing.T) {
	t.Helper()
	roots := make([][]byte, len(stores))
	journals := make([]int, len(stores))
	for i, store := range stores {
		root, err := store.RootHash()
		require.NoError(t, err)
		roots[i] = bytes.Clone(root)
		journals[i] = store.JournalLen()
	}
	return func(t *testing.T) {
		t.Helper()
		for i, store := range stores {
			root, err := store.RootHash()
			require.NoError(t, err)
			require.Equal(t, roots[i], root, "store %d root", i)
			require.Equal(t, journals[i], store.JournalLen(), "store %d journal", i)
		}
	}
}

func TestQualR24SP268I2ReadOnlyQueriesAndRoutes(t *testing.T) {
	for _, family := range []string{"F", "S"} {
		t.Run(family, func(t *testing.T) {
			token := qualSP268MetaToken(true, family)
			native := qualLanetP43MetaNodeOver(t, false, qualSP268MetaStore(t))
			classified := qualLanetP43MetaNodeOver(t, true, qualSP268MetaStore(t))
			require.NoError(t, classified.owner.BeginExecution())
			roots := make([][]byte, 2)
			nodes := []*qualSP225Node{native, classified}
			services := make([]*smartContract.SCQueryService, 2)
			records := make([][]byte, 2)
			queryStores := make([]*state.AccountsDB, 2)
			queryRoots := make([][]byte, 2)
			queryPeers := make([]*state.AccountsDB, 2)
			for i, n := range nodes {
				services[i], queryStores[i], queryPeers[i] = r24I2QueryService(t, n)
				queryRoot, err := queryStores[i].RootHash()
				require.NoError(t, err)
				queryRoots[i] = queryRoot
				records[i] = qualSP268MetaRecord(t, n, token)
				require.NotEmpty(t, records[i])
				roots[i], err = n.user.RootHash()
				require.NoError(t, err)
			}
			checkState := func(t *testing.T, i int) func(*testing.T) {
				t.Helper()
				return qualPre10I2ReadOnlyState(t, nodes[i].user, nodes[i].peer, queryStores[i], queryPeers[i])
			}
			checkNative := checkState(t, 0)
			query := func() *process.SCQuery {
				return &process.SCQuery{ScAddress: bytes.Clone(core.ESDTSCAddress), FuncName: "getTokenProperties", Arguments: [][]byte{[]byte(token)}}
			}
			want, _, err := services[0].ExecuteQuery(query())
			require.NoError(t, err)
			require.Equal(t, vmcommon.Ok, want.ReturnCode)
			require.Equal(t, []byte("Token"+family), want.ReturnData[0])
			checkNative(t)
			checkClassified := checkState(t, 1)
			got, _, err := services[1].ExecuteQuery(query())
			require.NoError(t, err)
			require.Equal(t, want, got)
			checkClassified(t)
			// Cross-VM route: read-only query into the installed system VM.
			vmInputs := func() *vmcommon.ContractCallInput { return qualSP225ESDTCall("getTokenProperties", []byte(token)) }
			checkNative = checkState(t, 0)
			baseCross, err := native.hook.ExecuteSmartContractCallOnOtherVM(vmInputs())
			require.NoError(t, err)
			checkNative(t)
			checkClassified = checkState(t, 1)
			actualCross, err := classified.hook.ExecuteSmartContractCallOnOtherVM(vmInputs())
			require.NoError(t, err)
			require.Equal(t, vmcommon.Ok, baseCross.ReturnCode)
			require.Equal(t, baseCross, actualCross)
			require.Equal(t, want.ReturnData, actualCross.ReturnData)
			checkClassified(t)

			// Local HTTP handlers, no listener, no network or transaction.
			routes := []string{"/hex", "/int", "/query", "/string"}
			payload, err := json.Marshal(groups.VMValueRequest{ScAddress: hex.EncodeToString(core.ESDTSCAddress), FuncName: "getTokenProperties", Args: []string{hex.EncodeToString([]byte(token))}})
			require.NoError(t, err)
			makeRouter := func(service *smartContract.SCQueryService) *gin.Engine {
				facade := &apiMock.FacadeStub{ExecuteSCQueryHandler: func(q *process.SCQuery) (*apiVM.VMOutputApi, apiData.BlockInfo, error) {
					require.Equal(t, core.ESDTSCAddress, q.ScAddress)
					require.Equal(t, [][]byte{[]byte(token)}, q.Arguments)
					output, _, err := service.ExecuteQuery(q)
					require.NoError(t, err)
					require.Equal(t, want.ReturnData, output.ReturnData)
					require.Equal(t, vmcommon.Ok, output.ReturnCode)
					return &apiVM.VMOutputApi{ReturnData: output.ReturnData, ReturnCode: output.ReturnCode.String(), ReturnMessage: output.ReturnMessage}, apiData.BlockInfo{}, nil
				}}
				group, err := groups.NewVmValuesGroup(facade)
				require.NoError(t, err)
				r := gin.New()
				var declared []config.RouteConfig
				for _, path := range routes {
					declared = append(declared, config.RouteConfig{Name: path, Open: true})
				}
				group.RegisterRoutes(r.Group("/vm-values"), config.ApiRoutesConfig{APIPackages: map[string]config.APIPackageConfig{"vm-values": {Routes: declared}}})
				return r
			}
			routers := []*gin.Engine{makeRouter(services[0]), makeRouter(services[1])}
			for _, path := range routes {
				t.Run(path[1:], func(t *testing.T) {
					var responses [][]byte
					for i, router := range routers {
						check := checkState(t, i)
						req := httptest.NewRequest(http.MethodPost, "/vm-values"+path, bytes.NewReader(payload))
						req.Header.Set("Content-Type", "application/json")
						res := httptest.NewRecorder()
						router.ServeHTTP(res, req)
						require.Equal(t, http.StatusOK, res.Code)
						check(t)
						responses = append(responses, res.Body.Bytes())
					}
					require.JSONEq(t, string(responses[0]), string(responses[1]))
					var decoded struct {
						Data  struct{ Data json.RawMessage }
						Error string
					}
					require.NoError(t, json.Unmarshal(responses[1], &decoded))
					require.Empty(t, decoded.Error)
					if path != "/query" {
						var v string
						require.NoError(t, json.Unmarshal(decoded.Data.Data, &v))
						switch path {
						case "/hex":
							require.Equal(t, hex.EncodeToString(want.ReturnData[0]), v)
						case "/int":
							require.Equal(t, new(big.Int).SetBytes(want.ReturnData[0]).String(), v)
						case "/string":
							require.Equal(t, string(want.ReturnData[0]), v)
						}
					} else {
						var out apiVM.VMOutputApi
						require.NoError(t, json.Unmarshal(decoded.Data.Data, &out))
						require.Equal(t, want.ReturnData, out.ReturnData)
						require.Equal(t, vmcommon.Ok.String(), out.ReturnCode)
					}
				})
			}
			for i, n := range nodes {
				require.Equal(t, records[i], qualSP268MetaRecord(t, n, token))
				root, err := n.user.Commit()
				require.NoError(t, err)
				require.Equal(t, roots[i], root)
				queryRoot, err := queryStores[i].Commit()
				require.NoError(t, err)
				require.Equal(t, queryRoots[i], queryRoot)
			}
		})
	}
}
