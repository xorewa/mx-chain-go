package drwa

import (
	"encoding/binary"
	"errors"
	"testing"

	"github.com/multiversx/mx-chain-core-go/core"
	"github.com/multiversx/mx-chain-core-go/marshal"
	"github.com/stretchr/testify/require"

	"github.com/multiversx/mx-chain-go/state"
	"github.com/multiversx/mx-chain-go/vm"
)

// The entry-77 sweep, limits dimension, for the registration readiness
// driver (DRWAOpenRegistrationReadiness) - the one operation of this lane
// outside the lease that has the funding owner ACCEPT: it opens the type
// effect and the burn-normalisation effect, each funded for three legs
// (DEFECTS item 37 looked for once, everywhere).
//
// The driver is not lease-bound: a refusal is the call's own error
// (ErrRegistrationDriver), which the processor turns into a denied
// transaction, and it is that for every limit - never vm.ErrDRWAExecution.
//
// The world is the drivers' world with a member every shard acknowledged.
// Its state already uses part of the chain-global budget, so the limits are
// swept from exactly that usage upwards on each axis, every owner (funding,
// admin effects, readiness, the member's effects owner) rebuilt with the
// same limits: at the usage itself the driver is refused, and from some
// limit on it opens both effects with their six legs; once it opens, every
// larger limit opens.
func TestQualSP238SweepLimitsNeverMakeTheReadinessDriverFatal(t *testing.T) {
	usage := func(w *sp238Drivers) (records, size, rate uint64) {
		account, err := w.accounts.LoadAccount(core.SystemAccountAddress)
		require.NoError(t, err)
		budget, _, err := account.(state.UserAccountHandler).RetrieveValue([]byte(scopedAdmissionPrefix + "budget"))
		require.NoError(t, err)
		require.Len(t, budget, 32)
		return binary.BigEndian.Uint64(budget), binary.BigEndian.Uint64(budget[8:]), binary.BigEndian.Uint64(budget[24:])
	}
	run := func(limits func(records, size, rate uint64) RegistrationResourceLimits) (opened bool) {
		w := sp238DriversNew(t)
		w.acknowledgeMember(0, 1, 2)
		// The owners are rebuilt over a committed store.
		_, commitErr := w.meta.store.Commit()
		require.NoError(t, commitErr)
		records, size, rate := usage(w)
		w.limits = limits(records, size, rate)
		w.build()
		w.rebuild()
		delta, err := NewCarrierFunding(ArgsCarrierFunding{Accounts: w.accounts, Marshaller: &marshal.GogoProtoMarshalizer{}, Hasher: w.meta.hasher,
			Block: w.meta.block, Prices: &sp238Prices{}, Limits: w.limits, RecordBytes: 4096})
		require.NoError(t, err)
		w.members, err = NewRegistrationEffectsOwner(ArgsRegistrationEffects{Accounts: w.accounts, Marshaller: &marshal.GogoProtoMarshalizer{},
			Hasher: w.meta.hasher, Block: w.meta.block, Funding: delta, Gas: func() uint64 { return 0 }, Shards: 3, Limits: w.limits, RecordBytes: 4096})
		require.NoError(t, err)
		w.drivers, err = NewRegistrationDrivers(ArgsRegistrationDrivers{Members: w.members, Readiness: w.readiness, Effects: w.effects, Families: w.families})
		require.NoError(t, err)
		output, _, driveErr := w.drivers.Drive(sp238Call(RegistrationReadinessFunctionName, []byte(sp232Token)), 1<<30)
		require.False(t, errors.Is(driveErr, vm.ErrDRWAExecution), "%+v: never the fatal class", w.limits)
		if driveErr != nil {
			require.ErrorIs(t, driveErr, ErrRegistrationDriver, "%+v: the call's own error", w.limits)
			require.Nil(t, output, "%+v", w.limits)
			return false
		}
		require.Len(t, sp232Transfers(output), 6, "%+v: both effects, three legs each", w.limits)
		return true
	}
	axis := func(label string, steps int, limits func(k uint64) func(records, size, rate uint64) RegistrationResourceLimits) {
		opened, refused, first := 0, 0, -1
		for k := 0; k <= steps; k++ {
			if run(limits(uint64(k))) {
				if opened == 0 {
					first = k
				}
				opened++
				continue
			}
			require.Zero(t, opened, "%s +%d: opened at a smaller limit, refused at a larger one", label, k)
			refused++
		}
		t.Logf("SP2-38_READINESS_DRIVER_BUDGET %s: refused %d, opened %d, first opened at usage + %d", label, refused, opened, first)
		require.Positive(t, refused, label)
		require.Positive(t, opened, label)
	}
	const ample = uint64(1 << 30)
	axis("retained records", 12, func(k uint64) func(records, size, rate uint64) RegistrationResourceLimits {
		return func(records, size, rate uint64) RegistrationResourceLimits {
			return RegistrationResourceLimits{Records: records + k, RetainedBytes: ample, NewRecordsPerEpoch: ample}
		}
	})
	axis("new records per epoch", 12, func(k uint64) func(records, size, rate uint64) RegistrationResourceLimits {
		return func(records, size, rate uint64) RegistrationResourceLimits {
			return RegistrationResourceLimits{Records: ample, RetainedBytes: ample, NewRecordsPerEpoch: rate + k}
		}
	})
	axis("retained bytes (x512)", 24, func(k uint64) func(records, size, rate uint64) RegistrationResourceLimits {
		return func(records, size, rate uint64) RegistrationResourceLimits {
			return RegistrationResourceLimits{Records: ample, RetainedBytes: size + k*512, NewRecordsPerEpoch: ample}
		}
	})
}
