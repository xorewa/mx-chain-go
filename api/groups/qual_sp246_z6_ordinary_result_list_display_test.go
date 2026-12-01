package groups_test

import (
	"encoding/json"
	"math/big"
	"net/http"
	"net/http/httptest"
	"testing"

	dataTx "github.com/multiversx/mx-chain-core-go/data/transaction"
	"github.com/multiversx/mx-chain-go/api/groups"
	"github.com/multiversx/mx-chain-go/api/mock"
	"github.com/stretchr/testify/require"
)

// Ordinary public display of already supplied result rows. This does not
// create or authenticate results, or establish any economic value outcome.
func TestQualSP246Z6OrdinaryResultListDisplay(t *testing.T) {
	wide, ok := new(big.Int).SetString("18446744073709551617", 10)
	require.True(t, ok)
	calls := 0
	f := &mock.FacadeStub{GetSCRsByTxHashCalled: func(query, result string) ([]*dataTx.ApiSmartContractResult, error) {
		calls++
		require.Equal(t, "ordinary-query", query)
		require.Equal(t, "ordinary-result", result)
		return []*dataTx.ApiSmartContractResult{
			{Hash: "display-first", Value: wide, IsRefund: true},
			{Hash: "display-second", Value: big.NewInt(7)},
		}, nil
	}}
	group, err := groups.NewTransactionGroup(f)
	require.NoError(t, err)
	router := startWebServer(group, "transaction", getTransactionRoutesConfig())
	req := httptest.NewRequest(http.MethodGet, "/transaction/scrs-by-tx-hash/ordinary-query?scrHash=ordinary-result", nil)
	response := httptest.NewRecorder()
	router.ServeHTTP(response, req)
	require.Equal(t, http.StatusOK, response.Code)
	require.Equal(t, 1, calls)
	var envelope struct {
		Data struct {
			Results []map[string]json.RawMessage `json:"scrs"`
		} `json:"data"`
		Error string `json:"error"`
		Code  string `json:"code"`
	}
	require.NoError(t, json.Unmarshal(response.Body.Bytes(), &envelope))
	require.Empty(t, envelope.Error)
	require.Equal(t, "successful", envelope.Code)
	require.Len(t, envelope.Data.Results, 2)
	first, second := envelope.Data.Results[0], envelope.Data.Results[1]
	// Raw JSON numbers rather than float conversion preserve exact digits.
	require.Equal(t, `"display-first"`, string(first["hash"]))
	require.Equal(t, "18446744073709551617", string(first["value"]))
	require.Equal(t, "true", string(first["isRefund"]))
	require.Equal(t, `"display-second"`, string(second["hash"]))
	require.Equal(t, "7", string(second["value"]))
	require.NotContains(t, second, "isRefund")
	require.Equal(t, "18446744073709551617", wide.String())
}
