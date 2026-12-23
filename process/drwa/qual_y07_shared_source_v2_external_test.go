//go:build drwa_gas_measurement_qualification

package drwa_test

import (
	"math/big"
	"testing"

	"github.com/multiversx/mx-chain-core-go/data"
	"github.com/multiversx/mx-chain-core-go/data/smartContractResult"
	"github.com/multiversx/mx-chain-go/process/drwa"
	"github.com/multiversx/mx-chain-go/process/mock"
	"github.com/multiversx/mx-chain-go/process/smartContract/processorV2"
	"github.com/multiversx/mx-chain-go/state"
	"github.com/multiversx/mx-chain-go/testscommon"
	"github.com/multiversx/mx-chain-go/testscommon/cache"
	vmcommon "github.com/multiversx/mx-chain-vm-common-go"
	"github.com/stretchr/testify/require"
)

func TestQualY07SharedV2SourceGasMeasurement(t *testing.T) {
	for _, tc := range []struct {
		name    string
		count   int
		minimum bool
	}{{"minimum-envelope", 1, true}, {"maximum-envelope", 1, false},
		{"shared-twenty-source", 20, false}} {
		t.Run(tc.name, func(t *testing.T) {
			var invoke drwa.Y07SharedSourceExecutor
			drwa.Y07RunSharedSourceBlock(t, tc.count, tc.minimum, func(t *testing.T, ctx drwa.X40FundedSourceContext) (*vmcommon.VMOutput, *smartContractResult.SmartContractResult, error) {
				if invoke == nil {
					cached := cache.NewCacherMock()
					var forwarded []data.TransactionHandler
					var charged []*big.Int
					var refunds []uint64
					args := x40NativeV2Args(ctx.Source, ctx.Source.Coordinator, ctx.Accounts, ctx.BuiltInCost)
					args.DRWADirectHolderOwner = ctx.Owner
					args.VMOutputCacher = cached
					args.ScrForwarder = &mock.IntermediateTransactionHandlerMock{AddIntermediateTransactionsCalled: func(txs []data.TransactionHandler, _ []byte) error {
						forwarded = append(forwarded, txs...)
						return nil
					}}
					args.TxFeeHandler = &mock.FeeAccumulatorStub{ProcessTransactionFeeCalled: func(fee, _ *big.Int, hash []byte) {
						charged = append(charged, new(big.Int).Set(fee))
					}}
					args.GasHandler = &testscommon.GasHandlerStub{SetGasRefundedCalled: func(refund uint64, _ []byte) {
						refunds = append(refunds, refund)
					}}
					sc, err := processorV2.NewSmartContractProcessorV2(args)
					require.NoError(t, err)
					invoke = func(t *testing.T, ctx drwa.X40FundedSourceContext) (*vmcommon.VMOutput, *smartContractResult.SmartContractResult, error) {
						payer, e := ctx.Accounts.GetExistingAccount(ctx.Transaction.SndAddr)
						require.NoError(t, e)
						beforeResults, beforeFees, beforeRefunds := len(forwarded), len(charged), len(refunds)
						code, e := sc.ExecuteDRWADirectHolderOriginal(ctx.Transaction, payer.(state.UserAccountHandler), nil, ctx.Lease)
						if e != nil {
							return nil, nil, e
						}
						require.Equal(t, vmcommon.Ok, code)
						require.Len(t, forwarded, beforeResults+1)
						require.Len(t, charged, beforeFees+1)
						require.Len(t, refunds, beforeRefunds+1)
						require.Zero(t, refunds[beforeRefunds], "source work retains its remaining gas in the result")
						observed, ok := cached.Get(ctx.Hash)
						require.True(t, ok)
						out, ok := observed.(*vmcommon.VMOutput)
						require.True(t, ok)
						result, ok := forwarded[beforeResults].(*smartContractResult.SmartContractResult)
						require.True(t, ok)
						retained := ctx.Source.FeeHandler.ComputeFeeForProcessing(ctx.Transaction, result.GasLimit)
						prepaid := ctx.Source.FeeHandler.ComputeTxFee(ctx.Transaction)
						require.Zero(t, new(big.Int).Add(charged[beforeFees], retained).Cmp(prepaid))
						t.Logf("Y07_SHARED_V2_RESULT nonce=%d fee=%s", ctx.Transaction.Nonce, charged[beforeFees])
						return out, result, nil
					}
				}
				return invoke(t, ctx)
			})
		})
	}
}
