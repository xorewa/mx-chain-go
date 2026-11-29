package drwa

import (
	"fmt"
	"testing"

	vmcommon "github.com/multiversx/mx-chain-vm-common-go"
	"github.com/stretchr/testify/require"

	"github.com/multiversx/mx-chain-go/vm"
)

// The activation and gas (the reading of ACTIVATION_WRITE_VS_PRECHECK.md,
// finding 3, measured). By the lines the activation uses gas at one place
// only: the call's gas against the activation's fixed price, before the
// precheck (activationIngress.go, the entry's first condition); its write
// funds nothing - the node host's completion charges the record budget, and
// the replications are funded by their own driver transactions. So no gas
// should pass the entry and fail inside the write.
//
// Measured through the real processor on the signed original: the same
// call (its gas limit fixed by the world) against a price swept from 1 to
// above the call's gas, with the boundary found by bisection. Whatever the
// price: no processor error, never the DRWA execution error, the result Ok
// or a user error; a refused call leaves the token in BootstrapDeny with no
// genesis effect. There is exactly one boundary: every price at or below it
// activates, every price above it is a denial.
func TestQualSP238NoGasOfAnActivationEndsInTheFatalClass(t *testing.T) {
	run := func(price uint64) bool {
		label := fmt.Sprintf("price %d", price)
		e := sp238EntryNew(t, &sp238Entry{gas: price})
		limit := e.r.w.tx.GasLimit
		require.EqualValues(t, 60000000, limit, "the call's gas limit is the world's")
		if price > limit {
			e.refused(label)
			return false
		}
		code, err := e.r.run()
		require.NoError(t, err, label)
		require.NotErrorIs(t, err, vm.ErrDRWAExecution, label)
		require.Contains(t, []vmcommon.ReturnCode{vmcommon.Ok, vmcommon.UserError}, code, label)
		if code == vmcommon.Ok {
			fields := qualA38Split(e.value(append([]byte(registrationActivationPrefix), e.token...)))
			require.Len(t, fields, 4, label)
			require.Equal(t, "Active", string(fields[2]), label)
			return true
		}
		fields := qualA38Split(e.value(append([]byte(registrationActivationPrefix), e.token...)))
		require.Len(t, fields, 3, label)
		require.Equal(t, "BootstrapDeny", string(fields[2]), label)
		return false
	}
	require.True(t, run(1))
	require.False(t, run(60000000), "the call's whole gas limit is never what the call receives")
	low, high := uint64(1), uint64(60000000) // run(low) activates, run(high) is denied
	for high-low > 1 {
		middle := low + (high-low)/2
		if run(middle) {
			low = middle
		} else {
			high = middle
		}
	}
	t.Logf("SP2-38_ACTIVATION_GAS_SWEEP call gas limit 60000000: highest price that activates %d, lowest price denied %d", low, high)
	// Around the boundary and far from it, the same two classes only.
	for _, price := range []uint64{2, 1000, 4000000, low - 2, low - 1, low, high, high + 1, high + 2, 70000000} {
		require.Equal(t, price <= low, run(price), "price %d", price)
	}
}
