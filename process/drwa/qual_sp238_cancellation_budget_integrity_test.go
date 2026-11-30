package drwa

import (
	"encoding/binary"
	"errors"
	"testing"

	vmcommon "github.com/multiversx/mx-chain-vm-common-go"
	"github.com/stretchr/testify/require"

	"github.com/multiversx/mx-chain-go/vm"
)

// DEFECTS 49. WHAT THIS PINNED (513acd18de): the cancellation of an unused
// Bootstrap Intent, when the chain-global budget record's stored count is
// ABOVE the node's limit (an integrity failure of that record: retainedBudget
// refuses it), ended in the FATAL class - its budget check ran only inside the
// lease's journal, at the write. CORRECTED: the cancellation asks the budget
// read-only before the journal's first write, and the failure is an ordinary
// denial with nothing written. The withdrawal, the registration and the bootstrap intent give
// an ordinary denial on the same failure
// (TestQualSP238MEASUREMENTTheDispositionOfABudgetIntegrityFailureOnEachPath).
// Owner decision 77 item 2 (A): "every deterministic refusal becomes an
// ordinary denial". Control: the stored count AT the limit is accepted.
func TestQualSP238ACancellationOverABudgetRecordAboveItsLimitIsAnOrdinaryDenial(t *testing.T) {
	for _, stored := range []uint64{1, 2} {
		c := sp238CancellationNew(t, 0, nil, nil)
		c.armCancellation(3000000)
		c.w.candidate.ingress.args.Limits = RegistrationResourceLimits{Records: 1, RetainedBytes: 1 << 20, NewRecordsPerEpoch: 100}
		key := []byte(scopedAdmissionPrefix + "budget")
		budget := append([]byte{}, c.system(key)...)
		require.Len(t, budget, 32)
		binary.BigEndian.PutUint64(budget, stored)
		sp238Put(t, c.w.store, key, budget)
		code, err := c.run()
		if stored == 1 {
			require.NoError(t, err, "the control: the stored count at the limit")
			require.Equal(t, vmcommon.Ok, code)
			continue
		}
		// Before the correction: errors.Is(err, vm.ErrDRWAExecution) and
		// ExecutionFailed.
		require.NoError(t, err, "not a processing error")
		require.False(t, errors.Is(err, vm.ErrDRWAExecution), "never the fatal class")
		require.Equal(t, vmcommon.UserError, code)
		require.Equal(t, budget, c.system(key), "the budget record untouched")
		require.Equal(t, "OPEN", c.status(), "the intent stays OPEN: nothing written")
	}
}
