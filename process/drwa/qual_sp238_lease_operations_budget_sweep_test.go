package drwa

import (
	"encoding/binary"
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
	// Owner decision 106 (with 114 item 7 and 117): an otherwise valid
	// withdrawal is not refused because the budget is full. Before the
	// correction of DEFECTS 46 this line was require.Positive - the grid
	// crossed the withdrawal's boundary.
	// The one point of the grid that refuses a withdrawal is NOT a full
	// budget: at a limit of 1 retained record the world's planted budget
	// already holds 2 (the budget record and the genesis exempt record, owner
	// decision 128) - a stored count above the node's limit, an integrity
	// failure, which refuses every writer as an ordinary denial (owner
	// decisions 115, 77; DEFECTS 49). No limit at or above the planted base
	// refuses a withdrawal (decision 106). Before decision 128 this was
	// require.Zero.
	// Owner decisions 115 and 128 item 1: the base world's budget also counts
	// what the admission of decision-1 retained (5 records, 691 bytes). The
	// integrity-failure points are now every grid point below that planted
	// base - limits 1 to 4 retained records and 256 and 512 bytes - derived
	// here from the planted record itself. Before: require.Equal(t, 1, ...)
	// for both (the base of 2 records and 114 bytes: one point).
	base := sp238RegistrationNew(t, 1000, nil).system([]byte(scopedAdmissionPrefix + "budget"))
	belowBase := 0
	for v := uint64(1); v <= 16; v++ {
		if v < binary.BigEndian.Uint64(base) {
			belowBase++
		}
		if v*256 < binary.BigEndian.Uint64(base[8:]) {
			belowBase++
		}
	}
	require.Equal(t, 6, belowBase, "the planted base: 5 records, 691 bytes")
	require.Equal(t, belowBase, denials["the admission withdrawal"], "only the integrity-failure points refuse a withdrawal")
	// The same integrity-failure points; a cancellation retains nothing new
	// and no full budget refuses it. Before decision 128 this was
	// require.Zero.
	require.Equal(t, belowBase, denials["the cancellation"], "only the integrity-failure points refuse a cancellation")
}
