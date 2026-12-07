package groups

import (
	"encoding/json"
	"math/big"
	"testing"

	"github.com/gin-gonic/gin"
	"github.com/multiversx/mx-chain-core-go/data/api"
	"github.com/multiversx/mx-chain-core-go/data/transaction"
	"github.com/multiversx/mx-chain-go/api/shared"
	"github.com/stretchr/testify/require"
)

// The reviewed r46 source used one-key gin.H query envelopes; the current
// source uses typed query DTOs. Compare the exact JSON bytes produced by
// those two ordinary display expressions with shared native DTO values.
// This does not rebind the historical source lock or exercise admission.
func TestQualR38SP218HistoricalOrdinaryQueryWire(t *testing.T) {
	encode := func(payload interface{}) []byte {
		t.Helper()
		wire, err := json.Marshal(shared.GenericAPIResponse{Data: payload, Error: "", Code: shared.ReturnCodeSuccess})
		require.NoError(t, err)
		return wire
	}
	same := func(key string, historical interface{}, current interface{}) {
		t.Helper()
		require.Equal(t, encode(gin.H{key: historical}), encode(current))
	}
	for _, value := range []*api.Block{nil, {}, {Hash: "published-block", Nonce: 23, Round: 45, Shard: 1}} {
		same("block", value, ordinaryBlockQueryResponse[api.Block]{Block: value})
	}
	rows := [][]*transaction.ApiSmartContractResult{nil, {}, {
		{Hash: "first", Value: big.NewInt(7)}, {Hash: "second", Value: big.NewInt(11)},
	}}
	for _, list := range rows {
		same("scrs", list, ordinarySCRQueryResponse{Results: list})
		tx := &transaction.ApiTransactionResult{Hash: "ordinary-result", SmartContractResults: list}
		same("transaction", tx, ordinaryTransactionQueryResponse{Transaction: tx})
	}
	var transactionValue *transaction.ApiTransactionResult
	same("transaction", transactionValue, ordinaryTransactionQueryResponse{Transaction: transactionValue})
}
