package drwa

import (
	"errors"
	"testing"

	vmcommon "github.com/multiversx/mx-chain-vm-common-go"
	"github.com/stretchr/testify/require"

	"github.com/multiversx/mx-chain-go/vm"
)

// DEFECTS item 37, corrected. Before the correction this test PINNED THE
// DEFECT as a measurement (commit 7790972cb9): each registration below
// returned the lease's fatal class, vm.ErrDRWAExecution. It now asserts the
// corrected behaviour: an ordinary denial.
//
// The world's well-formed registration, on an ingress with the product's
// convergence host and the product's bootstrap readiness owner: when the
// HOST's own budget cannot hold the token's readiness phase - too few
// retained bytes, too few records, or too few new records in the epoch - the
// request's read-only check, which now asks the host for the whole list of
// what the creation's journal will retain (the consumption's records, the
// member's funding record, the phase's records), refuses with the budget's
// cause; the transaction is an ordinary denial, the intent stays OPEN and
// nothing is registered. Owner entry 77, rule A.
//
// Here the budget is too small by the host's limits alone (the ingress keeps
// ample ones) - not a node's shape, where one accessor gives every owner the
// same limits; that shape is TestQualSP238SweepLimitsOfANodeNeverMakeARegistrationFatal.
func TestQualSP238AHostBudgetThatCannotHoldThePhaseIsAnOrdinaryDenial(t *testing.T) {
	control := sp238RegistrationNew(t, 1000, nil)
	sp238RealHostWith(t, control, control.install(), RegistrationResourceLimits{Records: 1000, RetainedBytes: 1 << 20, NewRecordsPerEpoch: 100})
	code, err := control.run()
	require.NoError(t, err)
	require.Equal(t, vmcommon.Ok, code, "control: ample limits")
	require.Equal(t, uint64(1), control.count())

	for label, limits := range map[string]RegistrationResourceLimits{
		"64 retained bytes":           {Records: 1000, RetainedBytes: 64, NewRecordsPerEpoch: 100},
		"600 retained bytes":          {Records: 1000, RetainedBytes: 600, NewRecordsPerEpoch: 100},
		"one record":                  {Records: 1, RetainedBytes: 1 << 20, NewRecordsPerEpoch: 100},
		"two records":                 {Records: 2, RetainedBytes: 1 << 20, NewRecordsPerEpoch: 100},
		"one new record in the epoch": {Records: 1000, RetainedBytes: 1 << 20, NewRecordsPerEpoch: 1},
	} {
		r := sp238RegistrationNew(t, 1000, nil)
		ingress := r.install()
		sp238RealHostWith(t, r, ingress, limits)
		request, requestErr := ingress.request(sp238DirectLease(t, r), sp238DirectInput(t, r))
		require.Nil(t, request, label)
		require.ErrorIs(t, requestErr, ErrRegistrationIngress, label)
		require.ErrorIs(t, requestErr, errScopedAdmission, "%s: refused by the budget", label)
		code, err = r.run()
		require.NoError(t, err, "%s: not the fatal class", label)
		require.Equal(t, vmcommon.UserError, code, label)
		require.Zero(t, r.count(), label)
		require.Equal(t, "OPEN", r.status(), label)
	}
}

// The entry-77 sweep, limits dimension, in a NODE's shape: the ingress and
// the convergence host carry the SAME three limits (on a node one accessor
// gives them to every owner). For every limit set of a grid around what one
// registration retains - records, new records per epoch, retained bytes -
// the world's well-formed registration is either registered or an ordinary
// denial, never the fatal class; and both outcomes occur on each axis, so the
// grid crosses the boundary where the budget begins to hold a registration.
func TestQualSP238SweepLimitsOfANodeNeverMakeARegistrationFatal(t *testing.T) {
	run := func(limits RegistrationResourceLimits) (registered bool) {
		r := sp238RegistrationNew(t, 1000, nil)
		ingress := r.install()
		ingress.args.Limits = limits
		sp238RealHostWith(t, r, ingress, limits)
		code, err := r.run()
		require.NoError(t, err, "%+v: never the fatal class", limits)
		require.False(t, errors.Is(err, vm.ErrDRWAExecution), "%+v", limits)
		if code == vmcommon.Ok {
			require.Equal(t, uint64(1), r.count(), "%+v", limits)
			require.Equal(t, "CONSUMED", r.status(), "%+v", limits)
			return true
		}
		require.Equal(t, vmcommon.UserError, code, "%+v", limits)
		require.Zero(t, r.count(), "%+v", limits)
		require.Equal(t, "OPEN", r.status(), "%+v", limits)
		return false
	}
	axis := func(label string, values []uint64, limits func(v uint64) RegistrationResourceLimits) {
		first, denied, registered := uint64(0), 0, 0
		for _, v := range values {
			if run(limits(v)) {
				if registered == 0 {
					first = v
				}
				registered++
			} else {
				require.Zero(t, registered, "%s %d: a budget that held a registration at a smaller limit holds it at a larger one", label, v)
				denied++
			}
		}
		t.Logf("SP2-38_LIMITS_SWEEP %s: %d denied, %d registered, the smallest that registers: %d", label, denied, registered, first)
		require.Positive(t, denied, label)
		require.Positive(t, registered, label)
	}
	var counts, sizes []uint64
	for v := uint64(1); v <= 16; v++ {
		counts = append(counts, v)
	}
	for v := uint64(256); v <= 16384; v += 256 {
		sizes = append(sizes, v)
	}
	axis("retained records", counts, func(v uint64) RegistrationResourceLimits {
		return RegistrationResourceLimits{Records: v, RetainedBytes: 1 << 20, NewRecordsPerEpoch: 100}
	})
	axis("new records per epoch", counts, func(v uint64) RegistrationResourceLimits {
		return RegistrationResourceLimits{Records: 1000, RetainedBytes: 1 << 20, NewRecordsPerEpoch: v}
	})
	axis("retained bytes", sizes, func(v uint64) RegistrationResourceLimits {
		return RegistrationResourceLimits{Records: 1000, RetainedBytes: v, NewRecordsPerEpoch: 100}
	})
}
