package drwa

import (
	"encoding/binary"
	"errors"
	"testing"

	vmcommon "github.com/multiversx/mx-chain-vm-common-go"
	"github.com/stretchr/testify/require"

	"github.com/multiversx/mx-chain-go/vm"
)

// MEASUREMENT, before the correction of DEFECTS 41 and 46, of the disposition
// the product gives TODAY to an integrity failure of the chain-global budget
// record on each lease-bound path of the registration ingress (owner
// decision 115: "Genuine corrupted state retains its integrity-failure
// disposition"). The correction keeps each as measured here and gives the
// same disposition to an integrity failure of its second record; it designs
// none.
func TestQualSP238MEASUREMENTTheDispositionOfABudgetIntegrityFailureOnEachPath(t *testing.T) {
	key := []byte(scopedAdmissionPrefix + "budget")
	states := sp238BudgetIntegrityStates()
	type outcome struct {
		code  vmcommon.ReturnCode
		err   error
		fatal bool
	}
	plant := func(r *sp238Registration, change func([]byte, uint64) []byte) {
		current := r.system(key)
		require.Len(t, current, 32, "the world's budget record before it is corrupted")
		sp238Put(t, r.w.store, key, change(current, uint64(r.w.header.GetEpoch())))
	}
	run := map[string]func(change func([]byte, uint64) []byte) outcome{
		"the admission withdrawal": func(change func([]byte, uint64) []byte) outcome {
			w := sp238WithdrawalNew(t, 0, nil, nil)
			w.arm(4000000)
			plant(w.sp238Registration, change)
			code, err := w.run()
			require.Empty(t, w.withdrawn(), "nothing withdrawn")
			return outcome{code, err, errors.Is(err, vm.ErrDRWAExecution)}
		},
		"the registration": func(change func([]byte, uint64) []byte) outcome {
			r := sp238RegistrationNew(t, 1000, nil)
			r.install()
			plant(r, change)
			code, err := r.run()
			require.Zero(t, r.count(), "nothing registered")
			return outcome{code, err, errors.Is(err, vm.ErrDRWAExecution)}
		},
		// Added with the correction of DEFECTS 49 (it was the fatal class).
		"the cancellation of an unused intent": func(change func([]byte, uint64) []byte) outcome {
			c := sp238CancellationNew(t, 0, nil, nil)
			c.armCancellation(3000000)
			plant(c.sp238Registration, change)
			code, err := c.run()
			require.Equal(t, "OPEN", c.status(), "nothing cancelled")
			return outcome{code, err, errors.Is(err, vm.ErrDRWAExecution)}
		},
		"the bootstrap intent": func(change func([]byte, uint64) []byte) outcome {
			r := sp238IntentNew(t, 0, nil)
			r.install()
			plant(r, change)
			code, err := r.run()
			return outcome{code, err, errors.Is(err, vm.ErrDRWAExecution)}
		},
	}
	for path, execute := range run {
		for name, corrupt := range states {
			got := execute(corrupt)
			t.Logf("SP238_BUDGET_INTEGRITY %s, %s: code %v, error %v, fatal class %v", path, name, got.code, got.err, got.fatal)
			// MEASURED, every path and state: an ORDINARY DENIAL - a user
			// error of the call, no processing error, never the fatal class.
			require.NoError(t, got.err, "%s, %s", path, name)
			require.False(t, got.fatal, "%s, %s", path, name)
			require.Equal(t, vmcommon.UserError, got.code, "%s, %s", path, name)
		}
	}
}

// sp238BudgetIntegrityStates are the corrupted states of the chain-global
// budget record both measurements of this file plant.
func sp238BudgetIntegrityStates() map[string]func(current []byte, epoch uint64) []byte {
	return map[string]func(current []byte, epoch uint64) []byte{
		"the record absent":         func([]byte, uint64) []byte { return nil },
		"the record one byte short": func(current []byte, _ uint64) []byte { return append([]byte{}, current[:31]...) },
		"a count of zero": func(current []byte, _ uint64) []byte {
			c := append([]byte{}, current...)
			binary.BigEndian.PutUint64(c, 0)
			return c
		},
		"an epoch later than the block": func(current []byte, epoch uint64) []byte {
			c := append([]byte{}, current...)
			binary.BigEndian.PutUint64(c[16:], epoch+1)
			return c
		},
		// Added with the correction of DEFECTS 49.
		"a count above the node's limit": func(current []byte, _ uint64) []byte {
			c := append([]byte{}, current...)
			binary.BigEndian.PutUint64(c, 1<<40)
			return c
		},
	}
}

// MEASUREMENT, after the correction of DEFECTS 49 (Claude A's order: the
// standing fatal-class sweep over every lease-bound operation on a corrupted
// budget record): the remaining operations that charge or read the budget -
// the eight operations of Lane H's driven chain (the two replications, their
// redrives, their callbacks, the phase acknowledgement and the issuer's
// activation) and Lane S's setup seal and open - each with the budget record
// planted in each corrupted state directly before it. Measured: no processing
// error, never the fatal class, the result Ok or a user error; after a user
// error the record is exactly the one planted (the operation retained
// nothing) and, for the seal and the open, the lifecycle is unchanged. The
// worlds are Lane H's and Lane S's, used unchanged.
func TestQualSP238MEASUREMENTNoOtherLeaseBoundOperationIsFatalOnACorruptedBudgetRecord(t *testing.T) {
	key := []byte(scopedAdmissionPrefix + "budget")
	states := sp238BudgetIntegrityStates()
	check := func(label string, code vmcommon.ReturnCode, err error, planted, after []byte) string {
		t.Helper()
		require.NoError(t, err, label)
		require.NotErrorIs(t, err, vm.ErrDRWAExecution, label)
		require.NotEqual(t, vmcommon.ExecutionFailed, code, label)
		require.Contains(t, []vmcommon.ReturnCode{vmcommon.Ok, vmcommon.UserError}, code, label)
		// Whatever the result, no operation writes the budget record while it
		// is corrupted.
		require.Equal(t, planted, after, "%s: the budget record is the one planted", label)
		if code == vmcommon.UserError {
			return "user error"
		}
		return "ok"
	}
	for stage, name := range sp238HStages {
		for state, corrupt := range states {
			label := name + ", " + state
			s := sp238HStageNew(t)
			r := s.j.e.r
			var planted []byte
			code, err := s.run(t, stage, func() {
				current := r.system(key)
				require.Len(t, current, 32, "%s: the world's budget record before it is corrupted", label)
				planted = corrupt(current, uint64(r.w.header.GetEpoch()))
				sp238Put(t, r.w.store, key, planted)
			})
			got := check(label, code, err, planted, r.system(key))
			t.Logf("SP238_BUDGET_INTEGRITY_OTHER %s: %s", label, got)
			// MEASURED: every operation of the chain that reads the budget is
			// an ordinary denial on each corrupted state; the phase
			// acknowledgement, which rewrites an existing record at its size
			// and retains nothing new, does not read the budget record and is
			// admitted, leaving it as planted.
			require.Equal(t, map[bool]string{true: "ok", false: "user error"}[name == "DRWAAcknowledgePhase"], got, label)
		}
	}
	for _, next := range []string{"SETUP_SEALED", "OPEN"} {
		before := map[string]string{"SETUP_SEALED": "SETUP", "OPEN": "SETUP_SEALED"}[next]
		for state, corrupt := range states {
			label := next + ", " + state
			p := sp238SProcessorNew(t, &sp238SProcessor{names: true, next: next})
			current := p.r.system(key)
			require.Len(t, current, 32, "%s: the world's budget record before it is corrupted", label)
			planted := corrupt(current, uint64(p.r.w.header.GetEpoch()))
			sp238Put(t, p.r.w.store, key, planted)
			code, err := p.r.run()
			got := check(label, code, err, planted, p.r.system(key))
			if code == vmcommon.UserError {
				require.Equal(t, sp238SLifecycle(string(p.token), 1, before), p.lifecycle(), "%s: nothing written", label)
				require.Empty(t, p.legs(), "%s: nothing sent", label)
			}
			t.Logf("SP238_BUDGET_INTEGRITY_OTHER %s: %s", label, got)
			// MEASURED: the seal and the open are ordinary denials.
			require.Equal(t, "user error", got, label)
		}
	}
}
