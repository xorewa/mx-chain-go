package processorV2

import (
	"math/big"
	"testing"

	"github.com/multiversx/mx-chain-core-go/data/smartContractResult"
	"github.com/multiversx/mx-chain-core-go/data/transaction"
	vmData "github.com/multiversx/mx-chain-core-go/data/vm"
	"github.com/multiversx/mx-chain-core-go/marshal"
	"github.com/multiversx/mx-chain-go/process/economics"
	"github.com/multiversx/mx-chain-go/process/mock"
	vmcommon "github.com/multiversx/mx-chain-vm-common-go"
	"github.com/stretchr/testify/require"
)

// Observe the existing ordinary direct-call result constructor with the real
// economics implementation and the upstream unit economics fixture. This test
// stops at construction; it never submits, applies or persists the result.
func TestSP279OrdinaryRefundConstructorObservation(t *testing.T) {
	args := createMockSmartContractProcessorArguments()
	feeHandler, err := economics.NewEconomicsData(*createRealEconomicsDataArgs())
	require.NoError(t, err)
	args.EconomicsFee = feeHandler
	// Keep the ordinary fixture wholly in one logical shard.
	args.ShardCoordinator = &mock.CoordinatorStub{
		ComputeIdCalled: func([]byte) uint32 { return 0 },
		SelfIdCalled:    func() uint32 { return 0 },
	}
	sc, err := NewSmartContractProcessorV2(args)
	require.NoError(t, err)

	original := &transaction.Transaction{
		Nonce: 1, SndAddr: []byte("SRC"), RcvAddr: []byte("DST"),
		Value: big.NewInt(45), GasPrice: 2_000_000_000, GasLimit: 20_000_000,
	}
	hash := []byte("txHash")
	output := &vmcommon.VMOutput{
		ReturnCode: vmcommon.Ok, GasRemaining: 1_000, GasRefund: big.NewInt(0),
		ReturnData: [][]byte{[]byte("ok")},
	}

	// The fixture's 0.01 processing modifier gives 20,000,000 per gas.
	// 1,000 remaining gas therefore yields 20,000,000,000 in the result.
	expected := &smartContractResult.SmartContractResult{
		Nonce: 2, Value: big.NewInt(20_000_000_000),
		RcvAddr: original.SndAddr, SndAddr: original.RcvAddr,
		PrevTxHash: hash, OriginalTxHash: hash, GasPrice: original.GasPrice,
		CallType: vmData.DirectCall, Data: []byte("@6f6b@6f6b"),
	}
	actual, relayer := sc.createSCRForSenderAndRelayer(output, original, hash, vmData.DirectCall)
	require.Nil(t, relayer)
	require.Equal(t, expected.Value, actual.Value)
	require.Equal(t, uint64(0), actual.GasLimit)

	codec := &marshal.GogoProtoMarshalizer{}
	want, err := codec.Marshal(expected)
	require.NoError(t, err)
	got, err := codec.Marshal(actual)
	require.NoError(t, err)
	require.Equal(t, expected.Size(), len(got))
	require.Equal(t, want, got)

	// The fixture's 50,000 move gas is charged at the full price;
	// the remainder (including unused gas) uses the processing price.
	// Verify the two independently computed ordinary fee quantities agree
	// with the native consumed-fee calculation and constructed refund.
	moveFee := big.NewInt(100_000_000_000_000)
	processingBudget := big.NewInt(399_000_000_000_000)
	expectedBudget := new(big.Int).Add(moveFee, processingBudget)
	expectedConsumed := new(big.Int).Sub(expectedBudget, expected.Value)
	consumedFee, developerReward := sc.computeTotalConsumedFeeAndDevRwd(original, output, 0)
	require.Equal(t, expectedConsumed, consumedFee)
	require.Equal(t, expectedBudget, new(big.Int).Add(consumedFee, actual.Value))
	require.Equal(t, big.NewInt(119_694_000_000_000), developerReward)
	t.Logf("ordinary same-shard economics fixture budget=%s consumed_fee=%s developer_reward=%s", expectedBudget, consumedFee, developerReward)

	var observed *smartContractResult.SmartContractResult
	allocations := testing.AllocsPerRun(10, func() {
		observed, _ = sc.createSCRForSenderAndRelayer(output, original, hash, vmData.DirectCall)
	})
	require.Equal(t, expected.Value, observed.Value)
	t.Logf("ordinary direct refund result count=1 bytes=%d input_remaining_gas=%d carried_gas=%d refund_value=%s constructor_host_allocations_per_call=%.0f",
		len(got), output.GasRemaining, actual.GasLimit, actual.Value, allocations)
}
