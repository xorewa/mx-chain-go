package processorV2

import (
	"bytes"
	"fmt"
	"math/big"
	"testing"

	"github.com/multiversx/mx-chain-core-go/core"
	"github.com/multiversx/mx-chain-core-go/data/smartContractResult"
	"github.com/multiversx/mx-chain-core-go/data/transaction"
	vmData "github.com/multiversx/mx-chain-core-go/data/vm"
	"github.com/multiversx/mx-chain-go/testscommon"
	"github.com/multiversx/mx-chain-go/vm"
	vmcommon "github.com/multiversx/mx-chain-vm-common-go"
	"github.com/stretchr/testify/require"
)

func TestQualX45OrdinaryESDTWrappedDRWAMarkerUsesUpstreamUserError(t *testing.T) {
	for _, function := range []string{core.BuiltInFunctionESDTTransfer, "DRWAUnknownOrdinaryBuiltIn"} {
		t.Run(function, func(t *testing.T) {
			input := &vmcommon.ContractCallInput{Function: function}
			hookErr := fmt.Errorf("ordinary hook: %w", vm.ErrDRWAExecution)
			calls := 0
			sc := &scProcessor{blockChainHook: &testscommon.BlockChainHookStub{
				ProcessBuiltInFunctionCalled: func(got *vmcommon.ContractCallInput) (*vmcommon.VMOutput, error) {
					require.Same(t, input, got)
					calls++
					return nil, hookErr
				},
			}}

			output, err := sc.resolveBuiltInFunctions(input)
			require.NoError(t, err)
			require.Equal(t, 1, calls)
			require.Equal(t, &vmcommon.VMOutput{
				ReturnCode: vmcommon.UserError, ReturnMessage: hookErr.Error(), GasRemaining: 0,
			}, output)
		})
	}
}

func TestQualX45NativeSystemSCRRequiresSourceAndCallType(t *testing.T) {
	data := []byte("DRWARegistryDelta@00")
	ordinary := &transaction.Transaction{Data: data, Value: big.NewInt(0)}
	receiver := bytes.Repeat([]byte{2}, 32)
	for _, tc := range []struct {
		name string
		scr  *smartContractResult.SmartContractResult
		want bool
	}{
		{"ordinary sender", &smartContractResult.SmartContractResult{SndAddr: receiver, Data: data, CallType: vmData.AsynchronousCall}, false},
		{"callback", &smartContractResult.SmartContractResult{SndAddr: core.ESDTSCAddress, Data: data, CallType: vmData.AsynchronousCallBack}, false},
		{"ordinary function", &smartContractResult.SmartContractResult{SndAddr: core.ESDTSCAddress, Data: []byte("ESDTTransfer@00"), CallType: vmData.AsynchronousCall}, false},
		{"native delivery", &smartContractResult.SmartContractResult{SndAddr: core.ESDTSCAddress, Data: data, CallType: vmData.AsynchronousCall}, true},
	} {
		t.Run(tc.name, func(t *testing.T) { require.Equal(t, tc.want, isDRWANativeSystemSCR(tc.scr)) })
	}
	require.False(t, isDRWANativeSystemSCR(ordinary))
}
