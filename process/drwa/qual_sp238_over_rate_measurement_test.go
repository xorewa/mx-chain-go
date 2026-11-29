package drwa

import (
	"encoding/binary"
	"errors"
	"fmt"
	"testing"

	vmcommon "github.com/multiversx/mx-chain-vm-common-go"
	"github.com/stretchr/testify/require"

	"github.com/multiversx/mx-chain-go/vm"
)

// MEASUREMENT for the question put to the owner on DEFECTS 46 (owner entry
// 106: a withdrawal's write is "counted against the rate but can never be
// refused by it"): what every budget user does TODAY when the stored budget
// record carries a per-epoch rate ABOVE its limit - a state no product writer
// produces today and that entry 106 would produce - in the SAME epoch and in
// the NEXT. Count and size are left in order; only the rate is planted.
// Nothing here is an expectation of the correction.
func sp238OverRatePlant(t *testing.T, current []byte, limit, epoch uint64) []byte {
	t.Helper()
	require.Len(t, current, 32)
	planted := append([]byte{}, current...)
	binary.BigEndian.PutUint64(planted[16:], epoch)
	binary.BigEndian.PutUint64(planted[24:], limit+1)
	return planted
}

func TestQualSP238MEASUREMENTABudgetRateAboveItsLimitForARegistration(t *testing.T) {
	limits := RegistrationResourceLimits{Records: 1000, RetainedBytes: 1 << 20, NewRecordsPerEpoch: 100}
	for _, when := range []string{"the same epoch", "the next epoch"} {
		t.Run(when, func(t *testing.T) {
			r := sp238RegistrationNew(t, 1000, nil)
			ingress := r.install()
			ingress.args.Limits = limits
			r.composeWith(limits)
			require.NoError(t, InstallMetachainCarrierNames(r.w.builtIns))
			sp238RealHostWith(t, r, ingress, limits)
			epoch := uint64(r.w.header.GetEpoch())
			require.NotZero(t, epoch)
			if when == "the next epoch" {
				epoch--
			}
			key := []byte(scopedAdmissionPrefix + "budget")
			planted := sp238OverRatePlant(t, qualRegistryValue(t, r.w.store.qualNativeStore, string(key)), limits.NewRecordsPerEpoch, epoch)
			sp238Put(t, r.w.store, key, planted)
			code, err := r.run()
			t.Logf("SP238_OVER_RATE registration, %s: code %v, error %v, fatal class %v, registered %d, intent %s", when, code, err,
				errors.Is(err, vm.ErrDRWAExecution), r.count(), r.status())
			// MEASURED TODAY: an ordinary denial, never the fatal class - and
			// in the NEXT epoch as in the same one: the record is refused
			// before the epoch's roll-over is reached, so a rate above the
			// limit does not clear with the epoch.
			require.NoError(t, err)
			require.Equal(t, vmcommon.UserError, code)
			require.Zero(t, r.count())
			require.Equal(t, "OPEN", r.status())
			require.Equal(t, planted, qualRegistryValue(t, r.w.store.qualNativeStore, string(key)), "nothing retained")
		})
	}
}

func TestQualSP238MEASUREMENTABudgetRateAboveItsLimitForTheDrivenOperations(t *testing.T) {
	budgetKey := []byte(scopedAdmissionPrefix + "budget")
	for stage, name := range sp238HStages {
		for _, limit := range []uint64{sp223Ample().NewRecordsPerEpoch, 100} {
			for _, when := range []string{"the same epoch", "the next epoch"} {
				s := sp238HStageNew(t)
				w := s.j.e.r.w
				epoch := uint64(w.header.GetEpoch())
				require.NotZero(t, epoch)
				if when == "the next epoch" {
					epoch--
				}
				var planted []byte
				code, err := s.run(t, stage, func() {
					planted = sp238OverRatePlant(t, s.j.e.value(budgetKey), limit, epoch)
					sp238Put(t, w.store, budgetKey, planted)
				})
				t.Logf("SP238_OVER_RATE %s, rate %d of %d, %s: code %v, error %v, fatal class %v, budget unchanged %v", name, limit+1, limit, when,
					code, err, errors.Is(err, vm.ErrDRWAExecution), fmt.Sprintf("%x", planted) == fmt.Sprintf("%x", s.j.e.value(budgetKey)))
				label := fmt.Sprintf("%s, rate %d of %d, %s", name, limit+1, limit, when)
				// MEASURED TODAY, every operation and state: never the fatal class.
				require.NoError(t, err, label)
				require.Contains(t, []vmcommon.ReturnCode{vmcommon.Ok, vmcommon.UserError}, code, label)
				if limit != sp223Ample().NewRecordsPerEpoch {
					continue
				}
				// MEASURED TODAY, the rate above the drivers' OWN limit: every
				// operation that consults the budget is denied - also a
				// redrive and a CALLBACK, which retain nothing new - in the
				// same epoch and in the next; only the acknowledgement, which
				// does not consult it, goes through.
				if name == "DRWAAcknowledgePhase" {
					require.Equal(t, vmcommon.Ok, code, label)
					continue
				}
				require.Equal(t, vmcommon.UserError, code, label)
				require.Equal(t, planted, s.j.e.value(budgetKey), label)
			}
		}
	}
}
