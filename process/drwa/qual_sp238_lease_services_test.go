package drwa

import (
	"testing"

	vmcommon "github.com/multiversx/mx-chain-vm-common-go"
	"github.com/stretchr/testify/require"

	"github.com/multiversx/mx-chain-go/vm"
)

// SP2-38: the lease's three services — the registration request, the
// bootstrap intent's retention and a registered lease operation — refuse a
// call that is not the call the lease verified and bound: asked before the
// lease has verified its transaction and bound its input, they give nothing,
// and the original operation then fails as a whole.
func TestQualSP238LeaseServicesServeOnlyTheBoundCall(t *testing.T) {
	services := map[string]func(lease vm.DRWANativeCallLease, input *vmcommon.ContractCallInput) error{
		"the registration request": func(lease vm.DRWANativeCallLease, input *vmcommon.ContractCallInput) error {
			request, err := lease.(vm.DRWARegistrationLease).DRWARegistration(input)
			require.Nil(t, request)
			return err
		},
		"the intent's retention": func(lease vm.DRWANativeCallLease, input *vmcommon.ContractCallInput) error {
			_, err := lease.(vm.DRWABootstrapIntentLease).RetainDRWABootstrapIntent(input)
			return err
		},
		"a lease operation": func(lease vm.DRWANativeCallLease, input *vmcommon.ContractCallInput) error {
			output, err := lease.(vm.DRWALeaseOperationLease).RunDRWALeaseOperation(input)
			require.Nil(t, output)
			return err
		},
	}
	for label, service := range services {
		r := sp238RegistrationNew(t, 1000, nil)
		r.install()
		w := r.w
		w.confirmEpoch()
		entered := false
		code, err := w.candidate.WithDRWANativeCall(w.tx, w.receipt, w.store, w.runtime, func(lease vm.DRWANativeCallLease) (vmcommon.ReturnCode, error) {
			entered = true
			// Nothing verified, nothing bound: the service gives nothing.
			serviceErr := service(lease, &vmcommon.ContractCallInput{Function: vm.DRWARegistrationFunction})
			require.ErrorIs(t, serviceErr, vm.ErrDRWAExecution, label)
			return vmcommon.Ok, nil
		})
		require.True(t, entered, label)
		require.ErrorIs(t, err, vm.ErrDRWAExecution, "%s: the refused service fails the original operation", label)
		require.Equal(t, vmcommon.ExecutionFailed, code, label)
		require.Zero(t, r.count(), label)
		require.Equal(t, "OPEN", r.status(), label)
	}
}
