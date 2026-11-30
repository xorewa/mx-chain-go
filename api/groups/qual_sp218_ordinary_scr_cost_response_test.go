package groups_test

import (
	"bytes"
	"encoding/json"
	"errors"
	"math/big"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/multiversx/mx-chain-core-go/data/smartContractResult"
	"github.com/multiversx/mx-chain-core-go/data/transaction"
	"github.com/multiversx/mx-chain-go/api/groups"
	"github.com/multiversx/mx-chain-go/api/mock"
	"github.com/multiversx/mx-chain-go/api/shared"
	"github.com/multiversx/mx-chain-go/config"
	"github.com/stretchr/testify/require"
)

// Exercise the ordinary cost-response API using only an in-memory facade.
// No transaction is executed, signed, submitted or persisted by this fixture.
func TestQualSP218OrdinarySCRCostResponse(t *testing.T) {
	input := &smartContractResult.SmartContractResult{
		Nonce: 7, Value: big.NewInt(3), Data: []byte("ordinary-cost"),
		SndAddr: []byte{1, 2}, RcvAddr: []byte{3, 4}, GasLimit: 100, GasPrice: 2,
	}
	payload, err := json.Marshal(input)
	require.NoError(t, err)
	type result struct {
		Data  *transaction.CostResponse `json:"data"`
		Error string                    `json:"error"`
		Code  string                    `json:"code"`
	}
	for _, tc := range []struct {
		name   string
		body   []byte
		fail   error
		status int
		calls  int
	}{
		{"estimate", payload, nil, http.StatusOK, 1},
		{"estimator unavailable", payload, errors.New("estimate unavailable"), http.StatusInternalServerError, 1},
		{"incomplete JSON", []byte("{"), nil, http.StatusBadRequest, 0},
	} {
		t.Run(tc.name, func(t *testing.T) {
			calls := 0
			facade := &mock.FacadeStub{
				SimulateSCRExecutionCostCalled: func(got *smartContractResult.SmartContractResult) (*transaction.CostResponse, error) {
					calls++
					require.Equal(t, input, got)
					return &transaction.CostResponse{GasUnits: 37}, tc.fail
				},
			}
			group, err := groups.NewTransactionGroup(facade)
			require.NoError(t, err)
			routes := getTransactionRoutesConfig()
			txRoutes := routes.APIPackages["transaction"]
			txRoutes.Routes = append(txRoutes.Routes, config.RouteConfig{Name: "/cost-scr", Open: true})
			routes.APIPackages["transaction"] = txRoutes
			server := startWebServer(group, "transaction", routes)
			recorder := httptest.NewRecorder()
			req := httptest.NewRequest(http.MethodPost, "/transaction/cost-scr", bytes.NewReader(tc.body))
			req.Header.Set("Content-Type", "application/json")
			server.ServeHTTP(recorder, req)
			require.Equal(t, tc.status, recorder.Code)
			require.Equal(t, tc.calls, calls)
			var got result
			require.NoError(t, json.Unmarshal(recorder.Body.Bytes(), &got))
			if tc.status == http.StatusOK {
				require.Equal(t, string(shared.ReturnCodeSuccess), got.Code)
				require.Equal(t, &transaction.CostResponse{GasUnits: 37}, got.Data)
				require.Empty(t, got.Error)
			} else {
				require.Nil(t, got.Data)
				require.NotEmpty(t, got.Error)
				if tc.fail != nil {
					require.Equal(t, tc.fail.Error(), got.Error)
					require.Equal(t, string(shared.ReturnCodeInternalError), got.Code)
				} else {
					require.Equal(t, string(shared.ReturnCodeRequestError), got.Code)
				}
			}
		})
	}
}
