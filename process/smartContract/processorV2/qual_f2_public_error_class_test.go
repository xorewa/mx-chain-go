package processorV2

import (
	"errors"
	"fmt"
	"testing"

	"github.com/multiversx/mx-chain-core-go/core"
	"github.com/multiversx/mx-chain-go/testscommon"
	"github.com/multiversx/mx-chain-go/vm"
	vmcommon "github.com/multiversx/mx-chain-vm-common-go"
	"github.com/stretchr/testify/require"
)

func TestQualF2PublicErrorKeepsNativeBuiltInClasses(t *testing.T) {
	for _, tc := range []struct {
		cause error
		fatal bool
	}{
		{errors.New("fixture ordinary error"), false},
		{errors.New(core.GetNodeFromDBErrorString), false},
		{fmt.Errorf("%w: fixture", vm.ErrDRWAExecution), true},
	} {
		sc, err := NewSmartContractProcessorV2(createMockSmartContractProcessorArguments())
		require.NoError(t, err)
		for _, wrapped := range []bool{false, true} {
			current := tc.cause
			if wrapped {
				current = vm.NewDRWAPublicError("invalid DRWA registry delta", current)
			}
			sc.blockChainHook = &testscommon.BlockChainHookStub{
				ProcessBuiltInFunctionCalled: func(*vmcommon.ContractCallInput) (*vmcommon.VMOutput, error) {
					return nil, current
				},
			}
			input := &vmcommon.ContractCallInput{}
			if tc.fatal {
				input.Function = "DRWARegistryDelta"
			}
			out, err := sc.resolveBuiltInFunctions(input, tc.fatal)
			if tc.fatal {
				require.Nil(t, out)
				require.Same(t, tc.cause, err)
				continue
			}
			require.NoError(t, err)
			require.Equal(t, vmcommon.UserError, out.ReturnCode)
			require.Zero(t, out.GasRemaining)
			require.Equal(t, current.Error(), out.ReturnMessage)
		}
	}
}
