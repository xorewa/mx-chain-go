package groups_test

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"

	dataTx "github.com/multiversx/mx-chain-core-go/data/transaction"
	"github.com/multiversx/mx-chain-go/api/groups"
	"github.com/multiversx/mx-chain-go/api/mock"
	"github.com/stretchr/testify/require"
)

// These are detached, already-presented ordinary display fields. The fixture
// has no native transaction, operation, parser, signer or execution outcome.
func TestQualSP247Z6OrdinaryMixedAssetDisplay(t *testing.T) {
	cases := []struct {
		label              string
		value              string
		tokens, quantities []string
		expected           string
	}{
		{"ordinary display wide", "18446744073709551617", []string{"item-A", "item-B", "item-A"}, []string{"340282366920938463463374607431768211457", "7", "5"},
			`{"value":"18446744073709551617","tokens":["item-A","item-B","item-A"],"esdtValues":["340282366920938463463374607431768211457","7","5"]}`},
		{"ordinary display zero", "0", []string{"item-B", "item-A"}, []string{"29", "11"},
			`{"value":"0","tokens":["item-B","item-A"],"esdtValues":["29","11"]}`},
	}
	for _, tc := range cases {
		t.Run(tc.label, func(t *testing.T) {
			calls := 0
			f := &mock.FacadeStub{GetTransactionHandler: func(hash string, withResults bool) (*dataTx.ApiTransactionResult, error) {
				calls++
				require.Equal(t, "ordinary-display", hash)
				require.False(t, withResults)
				return &dataTx.ApiTransactionResult{Value: tc.value, Tokens: tc.tokens, ESDTValues: tc.quantities}, nil
			}}
			group, err := groups.NewTransactionGroup(f)
			require.NoError(t, err)
			router := startWebServer(group, "transaction", getTransactionRoutesConfig())
			req := httptest.NewRequest(http.MethodGet, "/transaction/ordinary-display?withResults=false", nil)
			response := httptest.NewRecorder()
			router.ServeHTTP(response, req)
			require.Equal(t, http.StatusOK, response.Code)
			require.Equal(t, 1, calls)
			var envelope struct {
				Data struct {
					Transaction map[string]json.RawMessage `json:"transaction"`
				} `json:"data"`
				Error string `json:"error"`
				Code  string `json:"code"`
			}
			require.NoError(t, json.Unmarshal(response.Body.Bytes(), &envelope))
			require.Empty(t, envelope.Error)
			require.Equal(t, "successful", envelope.Code)
			fields := map[string]json.RawMessage{}
			for _, field := range []string{"value", "tokens", "esdtValues"} {
				require.Contains(t, envelope.Data.Transaction, field)
				fields[field] = envelope.Data.Transaction[field]
			}
			encoded, err := json.Marshal(fields)
			require.NoError(t, err)
			require.JSONEq(t, tc.expected, string(encoded))
		})
	}
}
