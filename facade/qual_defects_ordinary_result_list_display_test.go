package facade

import (
	"math/big"
	"testing"

	"github.com/multiversx/mx-chain-core-go/data/transaction"
	"github.com/multiversx/mx-chain-go/facade/mock"
	"github.com/stretchr/testify/require"
)

// The facade is a detached forwarding adapter here, not a live query or
// endpoint. Returned rows must retain their public display values and order.
func TestQualDefectsOrdinaryFacadeResultListDisplay(t *testing.T) {
	value, ok := new(big.Int).SetString("9007199254740997", 10)
	require.True(t, ok)
	rows := []*transaction.ApiSmartContractResult{
		{Hash: "second-display-row", Value: value, ReturnMessage: "second"},
		{Hash: "first-display-row", Value: big.NewInt(7), ReturnMessage: "first"},
	}
	calls := 0
	nf := &nodeFacade{apiResolver: &mock.ApiResolverStub{
		GetSCRsByTxHashCalled: func(txLabel, rowLabel string) ([]*transaction.ApiSmartContractResult, error) {
			calls++
			require.Equal(t, "parent-display", txLabel)
			require.Equal(t, "row-display", rowLabel)
			return rows, nil
		},
	}}
	got, err := nf.GetSCRsByTxHash("parent-display", "row-display")
	require.NoError(t, err)
	require.Equal(t, 1, calls)
	require.Len(t, got, 2)
	require.Equal(t, rows, got)
	require.Equal(t, "second-display-row", got[0].Hash)
	require.Equal(t, "9007199254740997", got[0].Value.String())
	require.Equal(t, "first-display-row", got[1].Hash)
	require.Equal(t, "7", got[1].Value.String())
}
