package processProxy

import (
	"bytes"
	"math/big"
	"testing"

	"github.com/multiversx/mx-chain-core-go/core"
	"github.com/multiversx/mx-chain-core-go/data"
	"github.com/multiversx/mx-chain-core-go/data/smartContractResult"
	"github.com/multiversx/mx-chain-core-go/data/transaction"
	"github.com/multiversx/mx-chain-go/common"
	"github.com/multiversx/mx-chain-go/process/smartContract"
	"github.com/multiversx/mx-chain-go/testscommon/economicsmocks"
	"github.com/multiversx/mx-chain-go/testscommon/enableEpochsHandlerMock"
	epochNotifierMock "github.com/multiversx/mx-chain-go/testscommon/epochNotifier"
	"github.com/multiversx/mx-chain-go/testscommon/vmcommonMocks"
	vmcommon "github.com/multiversx/mx-chain-vm-common-go"
	"github.com/stretchr/testify/require"
)

// The production and test proxies route ordinary read-only builtin validation
// to the selected native processor; the inert checker does not execute a token
// transfer or touch balances.
func TestQualF4SP218OrdinaryCheckerRouting(t *testing.T) {
	sender, receiver := bytes.Repeat([]byte{0x21}, 32), bytes.Repeat([]byte{0x22}, 32)
	token := []byte("SAMPLE-abcdef")
	payload := []byte(core.BuiltInFunctionESDTTransfer + "@53414d504c452d616263646566@07")
	args := createMockSmartContractProcessorArguments()
	args.ArgsParser = smartContract.NewArgumentParser()
	flags := enableEpochsHandlerMock.NewEnableEpochsHandlerStub(common.SCDeployFlag)
	flags.IsFlagEnabledInEpochCalled = func(flag core.EnableEpochFlag, epoch uint32) bool {
		return flag == common.SCProcessorV2Flag && epoch >= 1
	}
	args.EnableEpochsHandler = flags
	fees := args.EconomicsFee.(*economicsmocks.EconomicsHandlerMock)
	fees.ComputeGasLimitCalled = func(data.TransactionWithFeeHandler) uint64 { return 10 }
	calls, executes := 0, 0
	wantGas := uint64(0)
	checker := &vmcommonMocks.BuiltInFunctionExecutableStub{
		CheckIsExecutableCalled: func(s []byte, value *big.Int, r []byte, gas uint64, parsed [][]byte) error {
			calls++
			require.Equal(t, sender, s)
			require.Equal(t, receiver, r)
			require.Zero(t, value.Sign())
			require.Equal(t, wantGas, gas)
			require.Equal(t, [][]byte{token, {7}}, parsed)
			return nil
		},
		ProcessBuiltinFunctionCalled: func(vmcommon.UserAccountHandler, vmcommon.UserAccountHandler, *vmcommon.ContractCallInput) (*vmcommon.VMOutput, error) {
			executes++
			return &vmcommon.VMOutput{ReturnCode: vmcommon.Ok}, nil
		},
	}
	require.NoError(t, args.BuiltInFunctions.Add(core.BuiltInFunctionESDTTransfer, checker))
	proxy, err := NewSmartContractProcessorProxy(args, &epochNotifierMock.EpochNotifierStub{})
	require.NoError(t, err)
	testProxy, err := NewTestSmartContractProcessorProxy(args, &epochNotifierMock.EpochNotifierStub{})
	require.NoError(t, err)

	for _, epoch := range []uint32{0, 1} {
		proxy.EpochConfirmed(epoch, 0)
		testProxy.EpochConfirmed(epoch, 0)
		want := configuredProcessor(procV1)
		if epoch == 1 {
			want = procV2
		}
		require.Same(t, proxy.processorsCache[want], proxy.getProcessor())
		require.Same(t, testProxy.testProcessorsCache[want], testProxy.getProcessor())
		for _, item := range []struct {
			tx  data.TransactionHandler
			gas uint64
		}{
			{&transaction.Transaction{SndAddr: sender, RcvAddr: receiver, Value: big.NewInt(0), Data: payload, GasLimit: 100}, 90},
			{&smartContractResult.SmartContractResult{SndAddr: sender, RcvAddr: receiver, Value: big.NewInt(0), Data: payload, GasLimit: 100}, 100},
		} {
			wantGas = item.gas
			require.NoError(t, proxy.CheckBuiltinFunctionIsExecutable(core.BuiltInFunctionESDTTransfer, item.tx))
			require.NoError(t, testProxy.CheckBuiltinFunctionIsExecutable(core.BuiltInFunctionESDTTransfer, item.tx))
		}
	}
	require.Equal(t, 8, calls)
	require.Zero(t, executes)
}
