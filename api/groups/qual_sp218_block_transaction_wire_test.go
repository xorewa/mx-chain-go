package groups

import (
	"fmt"
	"math/big"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/gin-gonic/gin"
	"github.com/multiversx/mx-chain-core-go/data/api"
	"github.com/multiversx/mx-chain-core-go/data/smartContractResult"
	"github.com/multiversx/mx-chain-core-go/data/transaction"
	"github.com/multiversx/mx-chain-go/api/mock"
	"github.com/multiversx/mx-chain-go/config"
	"github.com/multiversx/mx-chain-go/node/external"
	txSimData "github.com/multiversx/mx-chain-go/process/transactionEvaluator/data"
	"github.com/stretchr/testify/require"
)

// The response body is compared without re-encoding; the first line of the
// golden file is the HTTP status produced by the untouched upstream route.
func sp218CompareHTTP(t *testing.T, candidate *gin.Engine, method, path, body string) {
	t.Helper()
	w := httptest.NewRecorder()
	req := httptest.NewRequest(method, path, strings.NewReader(body))
	req.Header.Set("Content-Type", "application/json")
	candidate.ServeHTTP(w, req)
	require.Equal(t, http.StatusOK, w.Code, w.Body.String())
	wire := append([]byte(fmt.Sprintf("%d\n", w.Code)), w.Body.Bytes()...)
	name := strings.NewReplacer("/", "_", "?", "_", "&", "_", "=", "-").Replace(t.Name() + "_" + method + "_" + path)
	sp218CheckHTTPGolden(t, name, wire)
}

func sp218CheckHTTPGolden(t *testing.T, name string, wire []byte) {
	t.Helper()
	want, err := os.ReadFile(filepath.Join("testdata", "sp218-upstream-5123176d1f", name+".golden"))
	require.NoError(t, err)
	require.Equal(t, string(want), string(wire), "upstream bytes %q; candidate bytes %q", want, wire)
}

func sp218RouteConfig(group string, paths ...string) config.ApiRoutesConfig {
	routes := make([]config.RouteConfig, 0, len(paths))
	for _, path := range paths {
		routes = append(routes, config.RouteConfig{Name: path, Open: true})
	}
	return config.ApiRoutesConfig{APIPackages: map[string]config.APIPackageConfig{group: {Routes: routes}}}
}

func sp218OrdinaryAPIFixture() (*transaction.ApiReceipt, *transaction.ApiSmartContractResult, *transaction.ApiLogs) {
	logs := &transaction.ApiLogs{Address: "ordinary", Events: []*transaction.Events{{Address: "ordinary", Identifier: "ESDTTransfer", Topics: [][]byte{[]byte("TOKEN-abcdef"), {1}}, Data: []byte("data")}}}
	rec := &transaction.ApiReceipt{Value: big.NewInt(91), TxHash: "aabb", Data: "insufficient funds", SndAddr: "sender"}
	scr := &transaction.ApiSmartContractResult{Hash: "ccdd", Value: big.NewInt(19), SndAddr: "sender", RcvAddr: "receiver", OriginalTxHash: "aabb", PrevTxHash: "eeff", Logs: logs}
	return rec, scr, logs
}

func TestQualSP218OrdinaryBlockRouteByteIdentity(t *testing.T) {
	rec, scr, logs := sp218OrdinaryAPIFixture()
	tx := &transaction.ApiTransactionResult{Hash: "aabb", Nonce: 17, Status: transaction.TxStatusFail, Receipt: rec, SmartContractResults: []*transaction.ApiSmartContractResult{scr}, Logs: logs}
	for _, tc := range []struct {
		name, query string
		opts        api.BlockQueryOptions
		block       *api.Block
	}{
		{"null", "", api.BlockQueryOptions{}, nil},
		{"empty", "", api.BlockQueryOptions{}, &api.Block{}},
		{"without-transactions", "?withTxs=false", api.BlockQueryOptions{}, &api.Block{Nonce: 17, Round: 23, Hash: "bbaa", MiniBlocks: []*api.MiniBlock{{Hash: "ddee", Type: "TxBlock"}}}},
		{"with-transactions", "?withTxs=true&withLogs=true", api.BlockQueryOptions{WithTransactions: true, WithLogs: true}, &api.Block{Nonce: 17, Round: 23, Hash: "bbaa", NumTxs: 1, MiniBlocks: []*api.MiniBlock{{Hash: "ddee", Type: "TxBlock", Transactions: []*transaction.ApiTransactionResult{tx}}, {Hash: "ffaa", Receipts: []*transaction.ApiReceipt{rec}}}}},
		{"hyperblock", "?withTxs=true&forHyperblock=true", api.BlockQueryOptions{WithTransactions: true, ForHyperblock: true}, &api.Block{Nonce: 17, Round: 23, Shard: ^uint32(0), Hash: "bbaa", MiniBlocks: []*api.MiniBlock{{Hash: "ddee", SourceShard: 0, DestinationShard: 1, Transactions: []*transaction.ApiTransactionResult{tx}}}}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			calls := 0
			facade := &mock.FacadeStub{
				GetBlockByNonceCalled: func(n uint64, opts api.BlockQueryOptions) (*api.Block, error) {
					require.Equal(t, uint64(17), n)
					require.Equal(t, tc.opts, opts)
					calls++
					return tc.block, nil
				},
				GetBlockByRoundCalled: func(n uint64, opts api.BlockQueryOptions) (*api.Block, error) {
					require.Equal(t, uint64(23), n)
					require.Equal(t, tc.opts, opts)
					calls++
					return tc.block, nil
				},
				GetBlockByHashCalled: func(h string, opts api.BlockQueryOptions) (*api.Block, error) {
					require.Equal(t, "bbaa", h)
					require.Equal(t, tc.opts, opts)
					calls++
					return tc.block, nil
				},
			}
			bg, err := NewBlockGroup(facade)
			require.NoError(t, err)
			candidate := gin.New()
			bg.RegisterRoutes(candidate.Group("/block"), sp218RouteConfig("block", "/by-nonce/:nonce", "/by-round/:round", "/by-hash/:hash"))
			for _, path := range []string{"/block/by-nonce/17", "/block/by-round/23", "/block/by-hash/bbaa"} {
				sp218CompareHTTP(t, candidate, http.MethodGet, path+tc.query, "")
			}
			require.Equal(t, 3, calls)
		})
	}
}

func TestQualSP218OrdinaryTransactionRouteByteIdentity(t *testing.T) {
	rec, scr, logs := sp218OrdinaryAPIFixture()
	for _, tc := range []struct {
		name        string
		tx          *transaction.ApiTransactionResult
		scrs        []*transaction.ApiSmartContractResult
		withResults bool
	}{
		{"null", nil, nil, false},
		{"empty", &transaction.ApiTransactionResult{}, []*transaction.ApiSmartContractResult{}, true},
		{"pending", &transaction.ApiTransactionResult{Hash: "aabb", Status: transaction.TxStatusPending}, nil, false},
		{"receipt", &transaction.ApiTransactionResult{Hash: "aabb", Status: transaction.TxStatusSuccess, Receipt: rec}, nil, true},
		{"scrs", &transaction.ApiTransactionResult{Hash: "aabb", Status: transaction.TxStatusSuccess, SmartContractResults: []*transaction.ApiSmartContractResult{scr}}, []*transaction.ApiSmartContractResult{scr}, true},
		{"failed-with-logs", &transaction.ApiTransactionResult{Hash: "aabb", Status: transaction.TxStatusFail, Receipt: rec, SmartContractResults: []*transaction.ApiSmartContractResult{scr}, Logs: logs}, []*transaction.ApiSmartContractResult{scr, {Hash: "eeff", Value: big.NewInt(0)}}, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			tx := &transaction.Transaction{Nonce: 7, Value: big.NewInt(0)}
			sends, simulations, costs, scrCosts, gets, scrGets := 0, 0, 0, 0, 0, 0
			facade := &mock.FacadeStub{
				CreateTransactionHandler: func(a *external.ArgsCreateTransaction) (*transaction.Transaction, []byte, error) {
					require.Equal(t, uint64(7), a.Nonce)
					return tx, []byte{0xaa, 0xbb}, nil
				},
				ValidateTransactionHandler: func(got *transaction.Transaction) error { require.Same(t, tx, got); return nil },
				ValidateTransactionForSimulationHandler: func(got *transaction.Transaction, check bool) error {
					require.Same(t, tx, got)
					require.True(t, check)
					return nil
				},
				SendBulkTransactionsHandler: func(txs []*transaction.Transaction) (uint64, error) {
					require.Equal(t, []*transaction.Transaction{tx}, txs)
					sends++
					return 1, nil
				},
				SimulateTransactionExecutionHandler: func(got *transaction.Transaction) (*txSimData.SimulationResultsWithVMOutput, error) {
					require.Same(t, tx, got)
					simulations++
					result := transaction.SimulationResults{Status: transaction.TxStatusSuccess}
					if tc.tx != nil {
						result.Status = tc.tx.Status
						result.Logs = tc.tx.Logs
						if tc.tx.Receipt != nil {
							result.Receipts = map[string]*transaction.ApiReceipt{"aabb": tc.tx.Receipt}
						}
						if len(tc.scrs) > 0 {
							result.ScResults = map[string]*transaction.ApiSmartContractResult{"ccdd": tc.scrs[0]}
						}
						if result.Status == transaction.TxStatusFail {
							result.FailReason = "insufficient funds"
						}
					}
					return &txSimData.SimulationResultsWithVMOutput{SimulationResults: result}, nil
				},
				ComputeTransactionGasLimitHandler: func(got *transaction.Transaction) (*transaction.CostResponse, error) {
					require.Same(t, tx, got)
					costs++
					result := &transaction.CostResponse{GasUnits: 50000}
					if tc.tx != nil {
						result.Logs = tc.tx.Logs
					}
					if len(tc.scrs) > 0 {
						result.SmartContractResults = map[string]*transaction.ApiSmartContractResult{"ccdd": tc.scrs[0]}
					}
					return result, nil
				},
				SimulateSCRExecutionCostCalled: func(got *smartContractResult.SmartContractResult) (*transaction.CostResponse, error) {
					require.Equal(t, uint64(7), got.Nonce)
					scrCosts++
					return &transaction.CostResponse{GasUnits: 123}, nil
				},
				GetTransactionHandler: func(h string, with bool) (*transaction.ApiTransactionResult, error) {
					require.Equal(t, "aabb", h)
					require.Equal(t, tc.withResults, with)
					gets++
					return tc.tx, nil
				},
				GetSCRsByTxHashCalled: func(h, s string) ([]*transaction.ApiSmartContractResult, error) {
					require.Equal(t, "aabb", h)
					require.Equal(t, "ccdd", s)
					scrGets++
					return tc.scrs, nil
				},
			}
			tg, err := NewTransactionGroup(facade)
			require.NoError(t, err)
			candidate := gin.New()
			tg.RegisterRoutes(candidate.Group("/transaction"), sp218RouteConfig("transaction", "/send", "/simulate", "/cost", "/cost-scr", "/:txhash", "/scrs-by-tx-hash/:txhash"))
			body := `{"nonce":7,"value":"0","sender":"sender","receiver":"receiver","gasPrice":1000000000,"gasLimit":50000,"chainID":"local","version":1}`
			for _, path := range []string{"/transaction/send", "/transaction/simulate?checkSignature=true", "/transaction/cost"} {
				sp218CompareHTTP(t, candidate, http.MethodPost, path, body)
			}
			sp218CompareHTTP(t, candidate, http.MethodPost, "/transaction/cost-scr", `{"nonce":7,"value":0}`)
			sp218CompareHTTP(t, candidate, http.MethodGet, fmt.Sprintf("/transaction/aabb?withResults=%t", tc.withResults), "")
			sp218CompareHTTP(t, candidate, http.MethodGet, "/transaction/scrs-by-tx-hash/aabb?scrHash=ccdd", "")
			require.Equal(t, []int{1, 1, 1, 1, 1, 1}, []int{sends, simulations, costs, scrCosts, gets, scrGets})
		})
	}
}
