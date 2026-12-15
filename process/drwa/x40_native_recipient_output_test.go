package drwa

import (
	"testing"

	vmcommon "github.com/multiversx/mx-chain-vm-common-go"
	"github.com/stretchr/testify/require"
)

type x40DeniedNativeFunction struct {
	vmcommon.BuiltinFunctionWithESDTTransferGate
}

func (f *x40DeniedNativeFunction) ProcessBuiltinFunctionWithESDTTransferGate(input *vmcommon.ContractCallInput,
	_ vmcommon.ESDTTransferAccountResolver, gate vmcommon.ESDTTransferGate,
) (*vmcommon.VMOutput, *vmcommon.ParsedESDTTransfers, error) {
	selected, err := gate.Classify(input.Function, [][]byte{input.Arguments[0]})
	if err != nil || !selected {
		return nil, nil, errRouteNativeGuard
	}
	if err = gate.CheckTransfer(input.Function, input.CallerAddr, nil, input); err != nil {
		return nil, nil, err
	}
	return &vmcommon.VMOutput{ReturnCode: vmcommon.UserError, ReturnMessage: "native denial"}, nil, nil
}

// Only an explicitly selected recipient-original wrapper may carry a non-OK
// output to its enclosing rollback. The ordinary wrapper still drops it.
func TestC2JNativeRecipientNonOKOutputIsolation(t *testing.T) {
	for _, capture := range []bool{false, true} {
		f := routeOperationFixture(t)
		op := f.operation(t)
		op.function = &x40DeniedNativeFunction{BuiltinFunctionWithESDTTransferGate: op.function}
		op.captureRecipientFailure = capture
		output, _, err := op.execute(f.input, &routeOperationTestGate{}, f.resolve)
		if capture {
			require.ErrorIs(t, err, errNativeRecipientDenial)
			require.NotNil(t, output)
			require.Equal(t, vmcommon.UserError, output.ReturnCode)
		} else {
			require.ErrorIs(t, err, errRouteNativeGuard)
			require.Nil(t, output)
		}
	}
}
