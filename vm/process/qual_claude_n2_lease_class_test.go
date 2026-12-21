package process

import (
	"errors"
	"fmt"
	"testing"

	"github.com/multiversx/mx-chain-go/vm"
	vmcommon "github.com/multiversx/mx-chain-vm-common-go"
	"github.com/stretchr/testify/require"
)

// SYNTHETIC TEST-ONLY: records what the System VM hands to the latch entry.
type claudeN2LatchEI struct {
	*qualSP238EI
	retained []error
}

func (e *claudeN2LatchEI) RetainDRWAExecutionError(err error) error {
	e.retained = append(e.retained, err)
	return fmt.Errorf("%w: latched", err)
}

// N-2 follow-up ruling on runDRWALeaseOperation: a node-local failure of a
// lease operation (vm.ErrDRWAExecution, including pending native work) is
// never the public refusal; it fails the block through the latch entry. A
// content refusal stays the public user error; an unavailable validator set
// is unchanged.
func TestQualClaudeN2LeaseOperationNodeLocalIsNeverPublic(t *testing.T) {
	input := qualSP238Input(vm.DRWAActivationFunction)
	lease := func(err error) *qualSP238OperationLease {
		return &qualSP238OperationLease{qualD20CallLease: &qualD20CallLease{expected: qualSP238Input(vm.DRWAActivationFunction)}, err: err}
	}
	genuine := fmt.Errorf("%w: this node's retained record is unavailable", vm.ErrDRWAExecution)
	pending := fmt.Errorf("%w: cursor lags", vm.ErrDRWANativeWorkPending)

	// Deterministic content refusal: public user error, as before.
	physical, _, _ := qualSP238Physical(t, true, vmcommon.Ok)
	output, err := qualSP238Run(t, physical, lease(errors.New("refused by committed state")), input)
	require.NoError(t, err)
	require.Equal(t, vmcommon.UserError, output.ReturnCode)
	require.Equal(t, "DRWA operation refused", output.ReturnMessage)

	for label, cause := range map[string]error{"genuine": genuine, "pending": pending} {
		physical, _, _ = qualSP238Physical(t, true, vmcommon.Ok)
		output, err = qualSP238Run(t, physical, lease(cause), input)
		require.ErrorIs(t, err, vm.ErrDRWAExecution, label)
		require.ErrorIs(t, err, cause, label)
		require.Nil(t, output, label)

		// Through the latch entry of the System VM context.
		physical, _, _ = qualSP238Physical(t, true, vmcommon.Ok)
		latch := &claudeN2LatchEI{qualSP238EI: physical.systemEI.(*qualSP238EI)}
		physical.systemEI = latch
		output, err = qualSP238Run(t, physical, lease(cause), input)
		require.ErrorIs(t, err, cause, label)
		require.ErrorContains(t, err, "latched", label)
		require.Nil(t, output, label)
		require.Equal(t, []error{cause}, latch.retained, label)
	}

	// Unchanged: the unavailable validator set is an execution failure.
	physical, _, _ = qualSP238Physical(t, true, vmcommon.Ok)
	output, err = qualSP238Run(t, physical, lease(vm.ErrDRWAValidatorSetUnavailable), input)
	require.ErrorIs(t, err, vm.ErrDRWAExecution)
	require.ErrorIs(t, err, vm.ErrDRWAValidatorSetUnavailable)
	require.Nil(t, output)
}
