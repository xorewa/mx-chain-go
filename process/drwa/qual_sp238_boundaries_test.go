package drwa

import (
	"testing"

	vmcommon "github.com/multiversx/mx-chain-vm-common-go"
	"github.com/stretchr/testify/require"
)

// Found by the mutation self-audit (block 1, M3): the boundaries of the
// programme authority installation's own checks were asserted on one side
// only. Each boundary value itself is accepted and the first value beyond it
// is refused: the gas the call has against the installation's price; the
// header time against the first and the last instant of a proof's window; a
// window of one instant; a window exactly as long as the node admits.
// World: header time 1,000, price 1,000, longest window 100.
func TestQualSP238AuthorityInstallationAtItsBoundaries(t *testing.T) {
	install := func(notBefore, notAfter, gas uint64) (uint64, error) {
		w := sp238InstallationNew(t)
		proofs := [][]byte{
			qualA38Envelope(w.message(0, w.token, notBefore, notAfter), w.keys[0], 0, 2, 4),
			qualA38Envelope(w.message(1, w.token, notBefore, notAfter), w.keys[1], 0, 2, 4),
		}
		return w.owner.Install(w.token, proofs, gas)
	}
	for _, c := range []struct {
		label               string
		notBefore, notAfter uint64
		gas                 uint64
		accepted            bool
	}{
		{"exactly the price", 950, 1040, 1000, true},
		{"one less than the price", 950, 1040, 999, false},
		{"the header time is the window's first instant", 1000, 1040, 1500, true},
		{"the window begins one instant after the header time", 1001, 1040, 1500, false},
		{"the header time is the window's last instant", 950, 1000, 1500, true},
		{"the window ended one instant before the header time", 950, 999, 1500, false},
		{"a window of one instant, the header time", 1000, 1000, 1500, true},
		{"a window that ends before it begins", 1001, 1000, 1500, false},
		{"a window exactly as long as the node admits", 950, 1050, 1500, true},
		{"a window one instant longer", 949, 1050, 1500, false},
	} {
		remaining, err := install(c.notBefore, c.notAfter, c.gas)
		if c.accepted {
			require.NoError(t, err, c.label)
			require.Equal(t, c.gas-1000, remaining, c.label)
			continue
		}
		require.ErrorIs(t, err, ErrProgrammeAuthorityInstallation, c.label)
		require.Zero(t, remaining, c.label)
	}
}

// The same for the withdrawal's and the cancellation's price against the gas
// the call arrives with: a call with exactly the price is admitted, a price
// one above the call's gas is a denial. The gas the operation sees is read
// from a first run and used as the price of the second.
func TestQualSP238WithdrawalAndCancellationAtExactlyTheirPrice(t *testing.T) {
	seen := func(run map[string]LeaseOperation, name string) *uint64 {
		var gas uint64
		operation := run[name]
		run[name] = func(call LeaseOperationCall) (*vmcommon.VMOutput, error) {
			gas = call.Input.GasProvided
			return operation(call)
		}
		return &gas
	}
	// Withdrawal.
	probe := sp238WithdrawalNew(t, 0, nil, nil)
	probe.arm(3000000)
	provided := seen(probe.w.candidate.operations.run, AdmissionWithdrawalFunctionName)
	code, err := probe.run()
	require.NoError(t, err)
	require.Equal(t, vmcommon.Ok, code)
	require.NotZero(t, *provided)
	exact := sp238WithdrawalNew(t, 0, nil, nil)
	exact.arm(*provided)
	code, err = exact.run()
	require.NoError(t, err)
	require.Equal(t, vmcommon.Ok, code, "the withdrawal with exactly its price")
	require.NotEmpty(t, exact.withdrawn())
	above := sp238WithdrawalNew(t, 0, nil, nil)
	above.arm(*provided + 1)
	code, err = above.run()
	require.NoError(t, err)
	require.Equal(t, vmcommon.UserError, code, "a price one above the call's gas")
	require.Empty(t, above.withdrawn())

	// Cancellation.
	first := sp238CancellationNew(t, 0, nil, nil)
	first.armCancellation(3000000)
	provided = seen(first.w.candidate.operations.run, IntentCancellationFunctionName)
	code, err = first.run()
	require.NoError(t, err)
	require.Equal(t, vmcommon.Ok, code)
	require.NotZero(t, *provided)
	same := sp238CancellationNew(t, 0, nil, nil)
	same.armCancellation(*provided)
	code, err = same.run()
	require.NoError(t, err)
	require.Equal(t, vmcommon.Ok, code, "the cancellation with exactly its price")
	require.Equal(t, "CANCELLED", same.status())
	more := sp238CancellationNew(t, 0, nil, nil)
	more.armCancellation(*provided + 1)
	code, err = more.run()
	require.NoError(t, err)
	require.Equal(t, vmcommon.UserError, code, "a price one above the call's gas")
	require.Equal(t, "OPEN", more.status())
}
