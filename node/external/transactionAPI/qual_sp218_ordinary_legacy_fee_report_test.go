package transactionAPI

import (
	"math/big"
	"testing"

	"github.com/multiversx/mx-chain-core-go/data/transaction"
	"github.com/multiversx/mx-chain-go/testscommon"
	"github.com/stretchr/testify/require"
)

// The legacy report is a detached display calculation. Nothing is submitted,
// authenticated, executed or installed by this fixture.
func TestQualSP218OrdinaryLegacyFeeReport(t *testing.T) {
	outer := &transaction.ApiTransactionResult{Epoch: 12, GasLimit: 120, GasPrice: 3,
		Tx: &transaction.Transaction{RcvAddr: []byte("display sender")}}
	args := [][]byte{[]byte("display recipient"), {7}, []byte("display memo"), []byte("opaque display field")}
	calculator := &testscommon.FeeComputerStub{
		ComputeGasLimitCalled: func(tx *transaction.ApiTransactionResult) uint64 {
			require.Same(t, outer, tx)
			return 20
		},
		ComputeTxFeeBasedOnGasUsedCalled: func(tx *transaction.ApiTransactionResult, used uint64) *big.Int {
			require.Same(t, outer, tx)
			require.Equal(t, uint64(20), used)
			return big.NewInt(60)
		},
		ComputeTransactionFeeCalled: func(tx *transaction.ApiTransactionResult) *big.Int {
			require.Equal(t, uint32(12), tx.Epoch)
			require.Equal(t, uint64(100), tx.Tx.GetGasLimit())
			return big.NewInt(300)
		},
	}
	processor := &gasUsedAndFeeProcessor{feeComputer: calculator}
	inner, total, ok := processor.handleRelayedV2(args, outer)
	require.True(t, ok)
	require.Equal(t, big.NewInt(360), total)
	require.Equal(t, uint32(12), inner.Epoch)
	require.Equal(t, &transaction.Transaction{Nonce: 7, GasLimit: 100, GasPrice: 3,
		SndAddr: []byte("display sender"), RcvAddr: []byte("display recipient"),
		Data: []byte("display memo"), Signature: []byte("opaque display field"), Value: big.NewInt(0)}, inner.Tx)
}
