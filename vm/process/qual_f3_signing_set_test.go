package process

import (
	"errors"
	"testing"

	"github.com/multiversx/mx-chain-go/vm"
	vmcommon "github.com/multiversx/mx-chain-vm-common-go"
	"github.com/stretchr/testify/require"
)

func TestQualF3LeaseSigningSetUnavailable(t *testing.T) {
	input := qualSP238Input(vm.DRWAActivationFunction)
	physical, trace, _ := qualSP238Physical(t, true, vmcommon.Ok)
	lease := &qualSP238OperationLease{qualD20CallLease: &qualD20CallLease{expected: input},
		err: errors.Join(errors.New("activation"), vm.ErrDRWAValidatorSetUnavailable)}
	output, err := qualSP238Run(t, physical, lease, input)
	require.ErrorIs(t, err, vm.ErrDRWAExecution)
	require.ErrorIs(t, err, vm.ErrDRWAValidatorSetUnavailable)
	require.Nil(t, output)
	require.Equal(t, []string{"clean", "address", "gas"}, *trace)
}
