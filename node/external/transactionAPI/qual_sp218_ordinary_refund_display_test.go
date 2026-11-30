package transactionAPI

import (
	"math/big"
	"testing"

	"github.com/multiversx/mx-chain-core-go/core"
	"github.com/multiversx/mx-chain-core-go/data/transaction"
	"github.com/multiversx/mx-chain-go/common"
	"github.com/multiversx/mx-chain-go/testscommon"
	"github.com/multiversx/mx-chain-go/testscommon/enableEpochsHandlerMock"
	"github.com/stretchr/testify/require"
)

// Report arithmetic over detached ordinary result DTOs; this calls no state or
// transaction-processing path and submits no transaction.
func TestQualSP218OrdinaryRefundDisplay(t *testing.T) {
	outer := &transaction.ApiTransactionResult{Epoch: 12, Sender: "display owner"}
	inner := &transaction.ApiTransactionResult{Epoch: 12}
	refund := big.NewInt(90)
	calculator := &testscommon.FeeComputerStub{
		ComputeGasUsedAndFeeBasedOnRefundValueCalled: func(tx *transaction.ApiTransactionResult, value *big.Int) (uint64, *big.Int) {
			require.Same(t, inner, tx)
			require.Equal(t, refund, value)
			return 30, big.NewInt(90)
		},
		ComputeGasLimitCalled: func(tx *transaction.ApiTransactionResult) uint64 {
			require.Same(t, outer, tx)
			return 20
		},
		ComputeTxFeeBasedOnGasUsedCalled: func(tx *transaction.ApiTransactionResult, used uint64) *big.Int {
			require.Same(t, outer, tx)
			require.Equal(t, uint64(20), used)
			return big.NewInt(60)
		},
	}
	processor := &gasUsedAndFeeProcessor{feeComputer: calculator, enableEpochsHandler: &enableEpochsHandlerMock.EnableEpochsHandlerStub{
		IsFlagEnabledInEpochCalled: func(flag core.EnableEpochFlag, epoch uint32) bool {
			require.Equal(t, common.FixRelayedBaseCostFlag, flag)
			require.Equal(t, uint32(12), epoch)
			return true
		},
	}}
	processor.setGasUsedAndFeeBaseOnRefundValue(outer, inner, refund)
	require.Equal(t, uint64(50), outer.GasUsed)
	require.Equal(t, "150", outer.Fee)
	require.Equal(t, big.NewInt(90), refund)
}
