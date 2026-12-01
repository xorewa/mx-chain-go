package groups_test

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/multiversx/mx-chain-core-go/data/transaction"
	"github.com/multiversx/mx-chain-go/api/groups"
	"github.com/multiversx/mx-chain-go/api/mock"
	"github.com/multiversx/mx-chain-go/api/shared"
	"github.com/stretchr/testify/require"
)

// The existing ordinary status and lineage fixtures are forwarded only through
// the public read API. No native transaction or protected operation is run.
func TestQualSP231Z7OrdinaryTransactionDisplay(t *testing.T) {
	for _, tc := range []struct {
		name, hash  string
		withResults bool
		fixture     transaction.ApiTransactionResult
		status      string
	}{
		{"source_pending", "61", false, transaction.ApiTransactionResult{Type: "normal", Hash: "61", Nonce: 7, Epoch: 42, SourceShard: 1, DestinationShard: 2, Status: transaction.TxStatusPending}, "pending"},
		{"destination_success", "62", false, transaction.ApiTransactionResult{Type: "normal", Hash: "62", Nonce: 7, Epoch: 42, SourceShard: 2, DestinationShard: 1, Status: transaction.TxStatusSuccess}, "success"},
		{"ordinary_result_lineage", "747848617368", true, transaction.ApiTransactionResult{Type: "normal", Hash: "747848617368", Nonce: 7, Status: transaction.TxStatusSuccess, SmartContractResults: []*transaction.ApiSmartContractResult{{Hash: "736348617368", OriginalTxHash: "747848617368", Receivers: []string{}}}}, "success"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			calls := 0
			facade := &mock.FacadeStub{GetTransactionHandler: func(hash string, withResults bool) (*transaction.ApiTransactionResult, error) {
				calls++
				require.Equal(t, tc.hash, hash)
				require.Equal(t, tc.withResults, withResults)
				return &tc.fixture, nil
			}}
			group, err := groups.NewTransactionGroup(facade)
			require.NoError(t, err)
			server := startWebServer(group, "transaction", getTransactionRoutesConfig())
			path := "/transaction/" + tc.hash
			if tc.withResults {
				path += "?withResults=true"
			}
			recorder := httptest.NewRecorder()
			server.ServeHTTP(recorder, httptest.NewRequest(http.MethodGet, path, nil))
			require.Equal(t, http.StatusOK, recorder.Code)
			require.Equal(t, 1, calls)
			var got struct {
				Data struct {
					Transaction struct {
						Hash, Type, Status                   string
						Nonce                                uint64
						Epoch, SourceShard, DestinationShard uint32
						SmartContractResults                 []struct {
							Hash           string
							OriginalTxHash string
						}
					} `json:"transaction"`
				} `json:"data"`
				Code, Error string
			}
			require.NoError(t, json.Unmarshal(recorder.Body.Bytes(), &got))
			require.Equal(t, string(shared.ReturnCodeSuccess), got.Code)
			require.Empty(t, got.Error)
			view := got.Data.Transaction
			require.Equal(t, "normal", view.Type)
			require.Equal(t, tc.hash, view.Hash)
			require.Equal(t, uint64(7), view.Nonce)
			require.Equal(t, tc.status, view.Status)
			if tc.withResults {
				require.Len(t, view.SmartContractResults, 1)
				require.Equal(t, "736348617368", view.SmartContractResults[0].Hash)
				require.Equal(t, "747848617368", view.SmartContractResults[0].OriginalTxHash)
			} else {
				require.Equal(t, uint32(42), view.Epoch)
				require.Equal(t, tc.fixture.SourceShard, view.SourceShard)
				require.Equal(t, tc.fixture.DestinationShard, view.DestinationShard)
				require.Empty(t, view.SmartContractResults)
			}
		})
	}
}
