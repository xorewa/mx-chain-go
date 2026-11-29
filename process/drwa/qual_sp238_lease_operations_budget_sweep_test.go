package drwa

import (
	"errors"
	"testing"

	vmcommon "github.com/multiversx/mx-chain-vm-common-go"
	"github.com/stretchr/testify/require"

	"github.com/multiversx/mx-chain-go/vm"
)

// The entry-77 sweep, limits dimension, for this lane's other lease-bound
// operations - the bootstrap intent, the admission withdrawal and the
// cancellation of an unused intent (DEFECTS item 37 looked for once,
// everywhere): each world's well-formed transaction under every limit set of
// a grid on the three axes is either accepted or an ordinary denial, NEVER
// the fatal class, and an outcome never turns back into a denial at a larger
// limit.
//
// These operations retain on the ingress's own budget only: none has a
// funding record or a withheld-effects record, and no other owner is in
// their worlds (the limits are the ingress's). The cancellation retains
// nothing new - it replaces the OPEN record by the CANCELLED one - and is
// accepted at every limit.
func TestQualSP238SweepLimitsNeverMakeAnIntentAWithdrawalOrACancellationFatal(t *testing.T) {
	axes := map[string]func(v uint64) RegistrationResourceLimits{
		"retained records": func(v uint64) RegistrationResourceLimits {
			return RegistrationResourceLimits{Records: v, RetainedBytes: 1 << 20, NewRecordsPerEpoch: 100}
		},
		"new records per epoch": func(v uint64) RegistrationResourceLimits {
			return RegistrationResourceLimits{Records: 1000, RetainedBytes: 1 << 20, NewRecordsPerEpoch: v}
		},
		"retained bytes (x256)": func(v uint64) RegistrationResourceLimits {
			return RegistrationResourceLimits{Records: 1000, RetainedBytes: v * 256, NewRecordsPerEpoch: 100}
		},
	}
	operations := map[string]func(limits RegistrationResourceLimits) (vmcommon.ReturnCode, error){
		"the bootstrap intent": func(limits RegistrationResourceLimits) (vmcommon.ReturnCode, error) {
			r := sp238IntentNew(t, 0, nil)
			r.install().args.Limits = limits
			return r.run()
		},
		"the admission withdrawal": func(limits RegistrationResourceLimits) (vmcommon.ReturnCode, error) {
			w := sp238WithdrawalNew(t, 0, nil, nil)
			w.arm(3000000)
			w.w.candidate.ingress.args.Limits = limits
			return w.run()
		},
		"the cancellation": func(limits RegistrationResourceLimits) (vmcommon.ReturnCode, error) {
			c := sp238CancellationNew(t, 0, nil, nil)
			c.armCancellation(3000000)
			c.w.candidate.ingress.args.Limits = limits
			return c.run()
		},
	}
	denials := map[string]int{}
	for operation, run := range operations {
		for axis, limits := range axes {
			accepted := false
			for v := uint64(1); v <= 16; v++ {
				code, err := run(limits(v))
				require.False(t, errors.Is(err, vm.ErrDRWAExecution), "%s, %s %d: never the fatal class", operation, axis, v)
				require.NoError(t, err, "%s, %s %d", operation, axis, v)
				if code == vmcommon.Ok {
					accepted = true
					continue
				}
				require.Equal(t, vmcommon.UserError, code, "%s, %s %d", operation, axis, v)
				require.False(t, accepted, "%s, %s %d: accepted at a smaller limit, denied at a larger one", operation, axis, v)
				denials[operation]++
			}
			require.True(t, accepted, "%s, %s: the grid reaches limits that hold the operation", operation, axis)
		}
	}
	t.Logf("SP2-38_LEASE_OPERATIONS_BUDGET denials: %v", denials)
	require.Positive(t, denials["the bootstrap intent"], "the grid crosses the intent's boundary")
	require.Positive(t, denials["the admission withdrawal"], "the grid crosses the withdrawal's boundary")
	require.Zero(t, denials["the cancellation"], "a cancellation retains nothing new")
}
