package drwa

import (
	"errors"
	"testing"

	vmcommon "github.com/multiversx/mx-chain-vm-common-go"
	"github.com/stretchr/testify/require"
)

// The D1 original has already stored all its materials. Sweep every write
// and save of the lawful redrive's funding record, retaining the existing
// rollback invariant. Initial material writes belong to the original's
// separate TestQualSP238ActivationUnderEveryStoreFault sweep.
func TestQualSP238ActivationRedriveUnderEveryWriteAndSaveFault(t *testing.T) {
	failure := errors.New("selected store fault")
	for label, redriveOf := range map[string]func(r *sp238Retention) func(output *vmcommon.VMOutput) error{
		"the activation's producer": func(r *sp238Retention) func(output *vmcommon.VMOutput) error {
			require.NoError(t, r.origin.SetDependencyLimits(sp238AmpleRetention))
			r.activate()
			activation, err := NewActivationStateOrigin(r.phase, r.funding)
			require.NoError(t, err)
			require.NoError(t, activation.SetDependencyLimits(sp238AmpleRetention))
			return func(output *vmcommon.VMOutput) error {
				_, e := activation.Redrive(output, r.e.token, 1, r.materials, sp238ActivationTotal)
				return e
			}
		},
	} {
		r := sp238RetentionNew(t)
		store := r.e.r.w.store
		redrive := redriveOf(r)
		_, err := store.Commit()
		require.NoError(t, err, label)
		root, journal := qualSP224State(t, store)
		whole := r.record()
		effect, err := r.origin.activationEffect(r.e.token, r.e.ceb.hash)
		require.NoError(t, err)
		before, err := r.funding.Read(ActivationStateCarrierClass, effect)
		require.NoError(t, err)
		require.NotNil(t, before)
		fault, restore := sp238Faulted(store.qualNativeStore, failure)

		// The count of an undisturbed redrive, reverted.
		require.NoError(t, redrive(&vmcommon.VMOutput{}), label)
		writes, saves := fault.writes, fault.saves
		require.Greater(t, writes, 0, label)
		require.Greater(t, saves, 0, label)
		require.NoError(t, store.RevertToSnapshot(journal), label)

		for n := 1; n <= writes+saves; n++ {
			fault.writes, fault.saves, fault.failWrite, fault.failSave = 0, 0, 0, 0
			if n <= writes {
				fault.failWrite = n
			} else {
				fault.failSave = n - writes
			}
			require.ErrorIs(t, redrive(&vmcommon.VMOutput{}), failure, "%s: position %d", label, n)
			require.NoError(t, store.RevertToSnapshot(journal), "%s: position %d", label, n)
			after, _ := qualSP224State(t, store)
			require.Equal(t, root, after, "%s: position %d: the store as before", label, n)
			require.Equal(t, whole, r.record(), "%s: position %d: the budget record", label, n)
		}
		fault.writes, fault.saves, fault.failWrite, fault.failSave = 0, 0, 0, 0
		output := &vmcommon.VMOutput{}
		require.NoError(t, redrive(output), label)
		require.NotEmpty(t, output.OutputAccounts, label)
		require.Equal(t, whole, r.record(), label)
		after, err := r.funding.Read(ActivationStateCarrierClass, effect)
		require.NoError(t, err)
		require.Equal(t, before.Redrives+1, after.Redrives)
		for i, reference := range r.others() {
			require.Equal(t, r.materials[i], r.e.value(r.key(reference)))
		}
		restore()
		t.Logf("SP2-38_REDRIVE_WRITE_FAULTS %s: %d key writes, %d account saves; each of the %d positions refused whole", label, writes, saves, writes+saves)
	}
}
