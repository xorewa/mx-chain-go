package groups

import (
	"encoding/json"
	"math/big"
	"strings"
	"testing"

	"github.com/multiversx/mx-chain-core-go/data/transaction"
	"github.com/multiversx/mx-chain-go/api/shared"
	"github.com/stretchr/testify/require"
)

// A detached result display has two public DTO representations. Check the
// same ordinary rows across both, independently of any request or producer.
func TestQualDefectsOrdinaryResultRepresentationParity(t *testing.T) {
	parent := strings.Repeat("17", 32)
	first := strings.Repeat("28", 32)
	second := strings.Repeat("39", 32)
	third := strings.Repeat("4c", 32)
	original := strings.Repeat("5d", 32)
	rows := []*transaction.ApiSmartContractResult{
		{Hash: first, OriginalTxHash: original, Value: big.NewInt(11)},
		{Hash: second, OriginalTxHash: original, Value: big.NewInt(2)},
		{Hash: third, Value: big.NewInt(0)},
	}
	legacy := func(data interface{}) []byte {
		t.Helper()
		wire, err := json.Marshal(shared.GenericAPIResponse{Data: data, Code: shared.ReturnCodeSuccess})
		require.NoError(t, err)
		return wire
	}
	attached := legacy(ordinaryTransactionQueryResponse{Transaction: &transaction.ApiTransactionResult{
		Hash: parent, SmartContractResults: rows,
	}})
	separate := legacy(ordinarySCRQueryResponse{Results: rows})
	attachedBefore, separateBefore := string(attached), string(separate)
	hash := func(value string) *shared.ObservationHash {
		v := shared.ObservationHash(value)
		return &v
	}
	want := []*shared.PublicObservationSubject{
		{TransactionHash: hash(first), OriginalTransactionHash: hash(original)},
		{TransactionHash: hash(second), OriginalTransactionHash: hash(original)},
		{TransactionHash: hash(third)},
	}
	fromAttached, err := ObservationSubjectsFromPublicTransactionResultsQuery(attached)
	require.NoError(t, err)
	fromSeparate, err := ObservationSubjectsFromPublicSCRQuery(separate)
	require.NoError(t, err)
	require.Equal(t, want, fromAttached)
	require.Equal(t, want, fromSeparate)
	require.Equal(t, fromAttached, fromSeparate)
	require.Equal(t, attachedBefore, string(attached))
	require.Equal(t, separateBefore, string(separate))
}
