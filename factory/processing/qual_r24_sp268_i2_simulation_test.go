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
	"github.com/multiversx/mx-chain-core-go/data"
	"github.com/multiversx/mx-chain-core-go/data/block"
	"github.com/multiversx/mx-chain-core-go/data/smartContractResult"
	"github.com/multiversx/mx-chain-core-go/data/transaction"
	"github.com/multiversx/mx-chain-go/api/groups"
	apiMock "github.com/multiversx/mx-chain-go/api/mock"
	"github.com/multiversx/mx-chain-go/config"
	"github.com/multiversx/mx-chain-go/factory"
	factoryMock "github.com/multiversx/mx-chain-go/factory/mock"
	"github.com/multiversx/mx-chain-go/node/external"
	txSimData "github.com/multiversx/mx-chain-go/process/transactionEvaluator/data"
	"github.com/multiversx/mx-chain-go/state"
	"github.com/multiversx/mx-chain-go/testscommon"
	dataMock "github.com/multiversx/mx-chain-go/testscommon/dataRetriever"
	"github.com/stretchr/testify/require"
)

func r24I2NativeEvaluator(t *testing.T, n *qualSP225Node) factory.TransactionEvaluator {
	t.Helper()
	n.pcf.state.(*factoryMock.StateComponentsHolderStub).AccountsAdapterAPICalled = func() state.AccountsAdapter { return n.user }
	coreComponents := n.pcf.coreData.(*factoryMock.CoreComponentsMock)
	coreComponents.TxVersionCheckHandler = &testscommon.TxVersionCheckerStub{}
	coreComponents.WasmVMChangeLockerInternal = &sync.RWMutex{}
	fees := qualLanetP43Fees()
	fees.GenesisTotalSupplyCalled = func() *big.Int { return big.NewInt(2000000000000) }
	coreComponents.EconomicsHandler = fees
	n.pcf.data.(*factoryMock.DataComponentsMock).DataPool = dataMock.NewPoolsHolderMock()
	n.pcf.data.(*factoryMock.DataComponentsMock).Blkc = &testscommon.ChainHandlerStub{GetCurrentBlockHeaderCalled: func() data.HeaderHandler { return &block.MetaBlock{Epoch: 12, Round: 440, Nonce: 5} }}
	n.pcf.config.SmartContractsStorageSimulate = n.pcf.config.SmartContractsStorage
	evaluator, vmFactory, err := n.pcf.createAPITransactionEvaluator(&testscommon.EpochStartTriggerStub{})
	require.NoError(t, err)
	require.NotNil(t, evaluator)
	t.Cleanup(func() { _ = vmFactory.BlockChainHookImpl().Close() })
	return evaluator
}

func TestQualR24SP268I2ReadOnlySimulationRoutes(t *testing.T) {
	token := qualSP268MetaToken(true, "F")
	nodes := []*qualSP225Node{
		qualLanetP43MetaNodeOver(t, false, qualSP268MetaStore(t)),
		qualLanetP43MetaNodeOver(t, true, qualSP268MetaStore(t)),
	}
	caller := bytes.Repeat([]byte{1}, 32)
	tx := func() *transaction.Transaction {
		return qualLanetP43TxOf(qualSP225ESDTCall("getTokenProperties", []byte(token)), 0)
	}
	roots := make([][]byte, 2)
	record := make([][]byte, 2)
	var evaluators []factory.TransactionEvaluator
	for i, n := range nodes {
		account, err := n.user.LoadAccount(caller)
		require.NoError(t, err)
		user := account.(state.UserAccountHandler)
		require.NoError(t, user.AddToBalance(big.NewInt(1<<42)))
		require.NoError(t, n.user.SaveAccount(account))
		_, err = n.user.Commit()
		require.NoError(t, err)
		if n.owner != nil {
			require.NoError(t, n.owner.BeginExecution())
		}
		record[i] = qualSP268MetaRecord(t, n, token)
		require.NotEmpty(t, record[i])
		roots[i], err = n.user.RootHash()
		require.NoError(t, err)
		evaluators = append(evaluators, r24I2NativeEvaluator(t, n))
	}
	// Both calls use the actual isolated simulation evaluator, not a
	// fabricated gas result; the facade only converts the HTTP DTO.
	checkState := func(t *testing.T, i int) func(*testing.T) {
		t.Helper()
		return qualPre10I2ReadOnlyState(t, nodes[i].user, nodes[i].peer)
	}
	checkNative := checkState(t, 0)
	expected, err := evaluators[0].SimulateTransactionExecution(tx())
	require.NoError(t, err)
	checkNative(t)
	checkClassified := checkState(t, 1)
	actual, err := evaluators[1].SimulateTransactionExecution(tx())
	require.NoError(t, err)
	require.Equal(t, expected, actual)
	require.Equal(t, transaction.TxStatusSuccess, actual.Status, actual.FailReason)
	require.NotNil(t, actual.VMOutput)
	require.Equal(t, []byte("TokenF"), actual.VMOutput.ReturnData[0])
	checkClassified(t)

	// Real evaluator results travel through the actual HTTP handlers. The
	// adapter supplies only the exact labelled synthetic read-only transaction
	// DTO; this does not qualify native signing, submission or interceptors.
	template := tx()
	frontend := transaction.FrontendTransaction{Nonce: template.Nonce, Value: template.Value.String(), Sender: hex.EncodeToString(caller),
		Receiver: hex.EncodeToString(core.ESDTSCAddress), GasPrice: template.GasPrice, GasLimit: template.GasLimit,
		Data: template.Data, ChainID: string(template.ChainID), Version: template.Version}
	body, err := json.Marshal(frontend)
	require.NoError(t, err)
	scr := &smartContractResult.SmartContractResult{Nonce: 0, Value: big.NewInt(0), SndAddr: caller, RcvAddr: core.ESDTSCAddress,
		Data: template.Data, GasPrice: template.GasPrice, GasLimit: template.GasLimit, OriginalTxHash: bytes.Repeat([]byte{1}, 32),
		PrevTxHash: bytes.Repeat([]byte{2}, 32)}
	scrBody, err := json.Marshal(scr)
	require.NoError(t, err)
	checkNative = checkState(t, 0)
	wantCost, err := evaluators[0].ComputeTransactionGasLimit(tx())
	require.NoError(t, err)
	require.Empty(t, wantCost.ReturnMessage)
	require.Positive(t, wantCost.GasUnits)
	checkNative(t)
	checkNative = checkState(t, 0)
	wantSCR, err := evaluators[0].SimulateSCRExecutionCost(scr)
	require.NoError(t, err)
	require.Empty(t, wantSCR.ReturnMessage)
	require.Positive(t, wantSCR.GasUnits)
	checkNative(t)
	routes := []string{"/cost", "/simulate", "/cost-scr"}
	makeRouter := func(evaluator factory.TransactionEvaluator) *gin.Engine {
		facade := &apiMock.FacadeStub{
			CreateTransactionHandler: func(a *external.ArgsCreateTransaction) (*transaction.Transaction, []byte, error) {
				require.Equal(t, frontend.Sender, a.Sender)
				require.Equal(t, frontend.Receiver, a.Receiver)
				require.Equal(t, frontend.Value, a.Value)
				require.Equal(t, frontend.Data, a.DataField)
				require.Equal(t, frontend.GasLimit, a.GasLimit)
				require.Equal(t, frontend.GasPrice, a.GasPrice)
				require.Equal(t, frontend.Nonce, a.Nonce)
				return tx(), []byte("synthetic-read-only-query"), nil
			},
			ValidateTransactionForSimulationHandler: func(input *transaction.Transaction, checkSignature bool) error {
				require.True(t, checkSignature)
				require.Equal(t, tx(), input)
				return nil
			},
			ComputeTransactionGasLimitHandler: func(input *transaction.Transaction) (*transaction.CostResponse, error) {
				require.Equal(t, tx(), input)
				return evaluator.ComputeTransactionGasLimit(input)
			},
			SimulateTransactionExecutionHandler: func(input *transaction.Transaction) (*txSimData.SimulationResultsWithVMOutput, error) {
				require.Equal(t, tx(), input)
				out, err := evaluator.SimulateTransactionExecution(input)
				require.NoError(t, err)
				require.Equal(t, transaction.TxStatusSuccess, out.Status, out.FailReason)
				require.Equal(t, expected.VMOutput.ReturnData, out.VMOutput.ReturnData)
				return out, nil
			},
			SimulateSCRExecutionCostCalled: func(input *smartContractResult.SmartContractResult) (*transaction.CostResponse, error) {
				require.Equal(t, scr, input)
				return evaluator.SimulateSCRExecutionCost(input)
			},
		}
		group, err := groups.NewTransactionGroup(facade)
		require.NoError(t, err)
		router := gin.New()
		var declared []config.RouteConfig
		for _, path := range routes {
			declared = append(declared, config.RouteConfig{Name: path, Open: true})
		}
		group.RegisterRoutes(router.Group("/transaction"), config.ApiRoutesConfig{APIPackages: map[string]config.APIPackageConfig{"transaction": {Routes: declared}}})
		return router
	}
	routers := []*gin.Engine{makeRouter(evaluators[0]), makeRouter(evaluators[1])}
	for _, path := range routes {
		t.Run(path[1:], func(t *testing.T) {
			var responses [][]byte
			for i, router := range routers {
				check := checkState(t, i)
				payload := body
				if path == "/cost-scr" {
					payload = scrBody
				}
				req := httptest.NewRequest(http.MethodPost, "/transaction"+path, bytes.NewReader(payload))
				req.Header.Set("Content-Type", "application/json")
				res := httptest.NewRecorder()
				router.ServeHTTP(res, req)
				require.Equal(t, http.StatusOK, res.Code, res.Body.String())
				check(t)
				responses = append(responses, res.Body.Bytes())
			}
			require.JSONEq(t, string(responses[0]), string(responses[1]))
			var decoded struct {
				Data  json.RawMessage
				Error string
			}
			require.NoError(t, json.Unmarshal(responses[1], &decoded))
			require.Empty(t, decoded.Error)
			if path == "/simulate" {
				var result struct {
					Result txSimData.SimulationResultsWithVMOutput
				}
				require.NoError(t, json.Unmarshal(decoded.Data, &result))
				require.Equal(t, transaction.TxStatusSuccess, result.Result.Status)
			} else {
				var cost transaction.CostResponse
				require.NoError(t, json.Unmarshal(decoded.Data, &cost))
				require.Positive(t, cost.GasUnits)
				require.Empty(t, cost.ReturnMessage)
				want := wantCost
				if path == "/cost-scr" {
					want = wantSCR
				}
				wire, err := json.Marshal(want)
				require.NoError(t, err)
				require.JSONEq(t, string(wire), string(decoded.Data))
			}
		})
	}
	for i, n := range nodes {
		require.Equal(t, record[i], qualSP268MetaRecord(t, n, token))
		root, err := n.user.RootHash()
		require.NoError(t, err)
		require.Equal(t, roots[i], root)
	}
}
