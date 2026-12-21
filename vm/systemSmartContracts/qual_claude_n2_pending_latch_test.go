package systemSmartContracts

import (
	"errors"
	"fmt"
	"testing"

	"github.com/multiversx/mx-chain-core-go/core"
	vmData "github.com/multiversx/mx-chain-core-go/data/vm"
	"github.com/multiversx/mx-chain-go/vm"
	vmcommon "github.com/multiversx/mx-chain-vm-common-go"
	"github.com/stretchr/testify/require"
)

// N-2 follow-up ruling: pending native work of this node fails the attempt
// (vm.ErrDRWAExecution) but is never latched, so the block-entry check never
// stops the node for it. A genuine execution failure is latched as before.
func TestQualClaudeN2PendingNativeWorkIsNeverLatched(t *testing.T) {
	host := &vmContext{drwaClassifierConfigured: true}
	pending := fmt.Errorf("%w: cursor lags", vm.ErrDRWANativeWorkPending)
	for attempt := 0; attempt < 3; attempt++ {
		err := host.RetainDRWAExecutionError(pending)
		require.ErrorIs(t, err, vm.ErrDRWAExecution)
		require.ErrorIs(t, err, vm.ErrDRWANativeWorkPending)
		require.Nil(t, host.drwaExecutionError.Load(), "pending is not latched")
		require.NoError(t, host.DRWAExecutionError())
	}

	genuine := errors.New("SYNTHETIC: retained record unavailable")
	err := host.RetainDRWAExecutionError(genuine)
	require.ErrorIs(t, err, vm.ErrDRWAExecution)
	require.ErrorIs(t, err, genuine)
	require.NotNil(t, host.drwaExecutionError.Load(), "a genuine failure is latched")
	latched := host.DRWAExecutionError()
	require.ErrorIs(t, latched, genuine)
	// An already latched failure stands; pending never replaces it.
	require.ErrorIs(t, host.RetainDRWAExecutionError(pending), genuine)
	require.ErrorIs(t, host.DRWAExecutionError(), genuine)
}

// N-2 follow-up sweep: the registration driver's node-local failure is never
// the public "driver operation refused"; a genuine fault is latched, pending
// work is not. A content refusal stays the public user error.
func TestQualClaudeN2DriverNodeLocalIsNeverPublic(t *testing.T) {
	call := qualSP238Input(vmData.DirectCall, "DRWADriverFixture", core.ESDTSCAddress)
	run := func(cause error) (*vmcommon.VMOutput, bool, error, *vmContext) {
		owner := &qualSP238Driver{publicClassifier: &publicClassifier{}, err: cause}
		_, context := qualSP234Contract(t, owner, core.FungibleESDT)
		context.SetGasProvided(1000)
		output, taken, err := context.driveDRWARegistration(call)
		return output, taken, err, context
	}
	output, taken, err, context := run(errors.New("refused by committed state"))
	require.True(t, taken)
	require.NoError(t, err)
	require.Equal(t, vmcommon.UserError, output.ReturnCode)
	require.Nil(t, context.drwaExecutionError.Load())

	pending := fmt.Errorf("%w: cursor lags", vm.ErrDRWANativeWorkPending)
	output, taken, err, context = run(pending)
	require.True(t, taken)
	require.Nil(t, output)
	require.ErrorIs(t, err, vm.ErrDRWANativeWorkPending)
	require.Nil(t, context.drwaExecutionError.Load(), "pending is not latched")

	genuine := fmt.Errorf("%w: this node's record is unavailable", vm.ErrDRWAExecution)
	output, taken, err, context = run(genuine)
	require.True(t, taken)
	require.Nil(t, output)
	require.ErrorIs(t, err, genuine)
	require.NotNil(t, context.drwaExecutionError.Load(), "a genuine fault is latched")
}
