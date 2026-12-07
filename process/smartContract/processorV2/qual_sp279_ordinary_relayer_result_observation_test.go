package processorV2

import (
	"math/big"
	"testing"

	"github.com/multiversx/mx-chain-core-go/data/smartContractResult"
	vmData "github.com/multiversx/mx-chain-core-go/data/vm"
	"github.com/multiversx/mx-chain-core-go/marshal"
	"github.com/multiversx/mx-chain-go/process/economics"
	"github.com/multiversx/mx-chain-go/process/mock"
	vmcommon "github.com/multiversx/mx-chain-vm-common-go"
	"github.com/stretchr/testify/require"
)

// Observe the ordinary, already constructed relayed SCR shape of the existing
// upstream refund test. Use the real unit economics implementation. Neither
// the input nor outputs are submitted, authorized, applied or persisted.
func TestSP279OrdinaryRelayedResultRefundObservation(t *testing.T) {
	args := createMockSmartContractProcessorArguments()
	feeHandler, err := economics.NewEconomicsData(*createRealEconomicsDataArgs())
	require.NoError(t, err)
	args.EconomicsFee = feeHandler
	args.ShardCoordinator = &mock.CoordinatorStub{
		ComputeIdCalled: func([]byte) uint32 { return 0 },
		SelfIdCalled:    func() uint32 { return 0 },
	}
	sc, err := NewSmartContractProcessorV2(args)
	require.NoError(t, err)

	input := &smartContractResult.SmartContractResult{
		Nonce: 4, Value: big.NewInt(0), RelayedValue: big.NewInt(0),
		SndAddr: []byte("sender11"), RcvAddr: []byte("receiver"), RelayerAddr: []byte("relayer1"),
		OriginalSender: []byte("original"), PrevTxHash: []byte("previous"), OriginalTxHash: []byte("originalHash"),
		GasLimit: 20_000_000, GasPrice: 2_000_000_000, CallType: vmData.DirectCall,
	}
	hash := []byte("currentHash")
	output := &vmcommon.VMOutput{
		ReturnCode: vmcommon.Ok, GasRemaining: 1_000, GasRefund: big.NewInt(0),
		ReturnData: [][]byte{[]byte("ok")},
	}

	// Existing fixture gas price 2,000,000,000 times the processing modifier
	// 0.01 equals 20,000,000. None of the remaining gas value goes to the
	// ordinary sender result; all 1,000 unused units go to the relayer result.
	expectedSender := &smartContractResult.SmartContractResult{
		Nonce: 5, Value: big.NewInt(0), SndAddr: input.RcvAddr, RcvAddr: input.SndAddr,
		PrevTxHash: hash, OriginalTxHash: input.OriginalTxHash, GasPrice: input.GasPrice,
		CallType: vmData.DirectCall, Data: []byte("@6f6b@6f6b"),
	}
	expectedRelayer := &smartContractResult.SmartContractResult{
		Nonce: 5, Value: big.NewInt(20_000_000_000), SndAddr: input.RcvAddr, RcvAddr: input.RelayerAddr,
		PrevTxHash: hash, OriginalTxHash: input.OriginalTxHash, OriginalSender: input.OriginalSender,
		GasPrice: input.GasPrice, CallType: vmData.DirectCall, ReturnMessage: []byte("gas refund for relayer"),
	}

	senderResult, relayerResult := sc.createSCRForSenderAndRelayer(output, input, hash, vmData.DirectCall)
	require.NotNil(t, senderResult)
	require.NotNil(t, relayerResult)
	require.Zero(t, senderResult.Value.Sign())
	require.Zero(t, senderResult.GasLimit)
	require.Equal(t, expectedRelayer.Value, relayerResult.Value)
	require.Zero(t, relayerResult.GasLimit)

	codec := &marshal.GogoProtoMarshalizer{}
	totalBytes := 0
	for _, result := range []struct {
		name     string
		expected *smartContractResult.SmartContractResult
		actual   *smartContractResult.SmartContractResult
	}{
		{"sender", expectedSender, senderResult},
		{"relayer", expectedRelayer, relayerResult},
	} {
		want, err := codec.Marshal(result.expected)
		require.NoError(t, err)
		got, err := codec.Marshal(result.actual)
		require.NoError(t, err)
		require.Equal(t, result.expected.Size(), len(got))
		require.Equal(t, want, got)
		totalBytes += len(got)
		t.Logf("ordinary result role=%s bytes=%d carried_gas=%d", result.name, len(got), result.actual.GasLimit)
	}

	// For this ordinary existing-SCR fixture there is no move-balance fee.
	// Verify processing budget = consumed fee + the two result values.
	processingBudget := big.NewInt(400_000_000_000_000)
	expectedConsumed := big.NewInt(399_980_000_000_000)
	consumed, developerReward := sc.computeTotalConsumedFeeAndDevRwd(input, output, 0)
	require.Equal(t, expectedConsumed, consumed)
	refunds := new(big.Int).Add(senderResult.Value, relayerResult.Value)
	require.Equal(t, processingBudget, new(big.Int).Add(consumed, refunds))
	require.Equal(t, big.NewInt(119_994_000_000_000), developerReward)

	var measuredSender, measuredRelayer *smartContractResult.SmartContractResult
	allocations := testing.AllocsPerRun(10, func() {
		measuredSender, measuredRelayer = sc.createSCRForSenderAndRelayer(output, input, hash, vmData.DirectCall)
	})
	require.Zero(t, measuredSender.Value.Sign())
	require.Equal(t, expectedRelayer.Value, measuredRelayer.Value)
	t.Logf("ordinary relayed refund results=2 total_bytes=%d input_remaining_gas=%d budget=%s consumed=%s refund=%s host_allocations_per_constructor_call=%.0f",
		totalBytes, output.GasRemaining, processingBudget, consumed, refunds, allocations)
}
