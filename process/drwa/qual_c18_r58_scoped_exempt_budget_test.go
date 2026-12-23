package drwa

import (
	"bytes"
	"encoding/binary"
	"errors"
	"math"
	"testing"

	"github.com/multiversx/mx-chain-go/state"
	"github.com/multiversx/mx-chain-go/vm"
	"github.com/stretchr/testify/require"
)

// c18ScopedAccount wraps the committed system account. A read of readKey
// fails on its failRead-th call; a write of writeKey always fails.
type c18ScopedAccount struct {
	state.UserAccountHandler
	readKey   []byte
	failRead  int
	reads     int
	readCause error
	writeKey  []byte
	writeErr  error
}

func (a *c18ScopedAccount) RetrieveValue(key []byte) ([]byte, uint32, error) {
	if a.readKey != nil && bytes.Equal(key, a.readKey) {
		a.reads++
		if a.reads == a.failRead {
			return nil, 0, a.readCause
		}
	}
	return a.UserAccountHandler.RetrieveValue(key)
}

func (a *c18ScopedAccount) SaveKeyValue(key []byte, value []byte) error {
	if a.writeKey != nil && bytes.Equal(key, a.writeKey) {
		return a.writeErr
	}
	return a.UserAccountHandler.SaveKeyValue(key, value)
}

type c18Usage struct{ count, size, rateEpoch, rate uint64 }

func c18UsageOf(raw []byte) c18Usage {
	return c18Usage{binary.BigEndian.Uint64(raw), binary.BigEndian.Uint64(raw[8:]), binary.BigEndian.Uint64(raw[16:]),
		binary.BigEndian.Uint64(raw[24:])}
}

func c18UsageBytes(u c18Usage) []byte {
	raw := make([]byte, 32)
	binary.BigEndian.PutUint64(raw, u.count)
	binary.BigEndian.PutUint64(raw[8:], u.size)
	binary.BigEndian.PutUint64(raw[16:], u.rateEpoch)
	binary.BigEndian.PutUint64(raw[24:], u.rate)
	return raw
}

// c18ScopedOQ4 is the scoped admission fixture with the (synthetic, default
// off) OQ4 switch on and a committed destination-exempt record. The planted
// exempt record itself is counted in the ordinary budget, as in TestY04.
func c18ScopedOQ4(t *testing.T, exempt c18Usage) (*qualScopedFixture, c18Usage) {
	t.Helper()
	f := qualScopedNew(t)
	f.records.EnableOQ4DestinationExemptBudget = true // synthetic fixture only; production default is off
	qualRecordPut(t, f.store, []byte(scopedDestinationExemptKey), c18UsageBytes(exempt))
	budget := c18ScopedBudget(t, f)
	budget.count++
	budget.size += uint64(len(scopedDestinationExemptKey) + 32)
	qualRecordPut(t, f.store, []byte(scopedAdmissionPrefix+"budget"), c18UsageBytes(budget))
	return f, budget
}

func c18ScopedBudget(t *testing.T, f *qualScopedFixture) c18Usage {
	t.Helper()
	account, err := f.records.codec.state.systemAccount()
	require.NoError(t, err)
	raw, _, err := account.RetrieveValue([]byte(scopedAdmissionPrefix + "budget"))
	require.NoError(t, err)
	require.Len(t, raw, 32)
	return c18UsageOf(raw)
}

func c18ScopedValue(t *testing.T, f *qualScopedFixture, key []byte) []byte {
	t.Helper()
	account, err := f.records.codec.state.systemAccount()
	require.NoError(t, err)
	raw, _, err := account.RetrieveValue(key)
	require.NoError(t, err)
	return raw
}

// reserve with the OQ4 switch on: the destination-exempt usage is counted
// against every limit but never charged into the ordinary budget record.
func TestC18R58ReserveCountsDestinationExemptWithoutChargingIt(t *testing.T) {
	exempt := c18Usage{count: 5, size: 500, rateEpoch: 10, rate: 2}
	f, budget := c18ScopedOQ4(t, exempt)
	account, err := f.records.codec.state.systemAccount()
	require.NoError(t, err)
	require.NoError(t, f.records.reserve(account, 10, 100))
	got := c18ScopedBudget(t, f)
	require.Equal(t, c18Usage{count: budget.count + 1, size: budget.size + 100, rateEpoch: 10, rate: 1}, got,
		"only the reserved record is charged; the exempt usage is subtracted again")
	require.Equal(t, c18UsageBytes(exempt), c18ScopedValue(t, f, []byte(scopedDestinationExemptKey)), "the exempt record is not written")

	// The same exempt usage fills the count limit: the next reservation is refused.
	f, budget = c18ScopedOQ4(t, exempt)
	f.records.limits.records = budget.count + exempt.count
	account, err = f.records.codec.state.systemAccount()
	require.NoError(t, err)
	err = f.records.reserve(account, 10, 100)
	require.ErrorIs(t, err, errScopedAdmission)
	require.Equal(t, vm.DRWADeterministic, vm.ClassOfDRWAError(err))
	require.Equal(t, budget, c18ScopedBudget(t, f), "a refused reservation writes nothing")

	// Without the exempt usage the same limit admits it.
	f.records.limits.records = budget.count + exempt.count - 1
	f.records.EnableOQ4DestinationExemptBudget = false
	account, err = f.records.codec.state.systemAccount()
	require.NoError(t, err)
	require.NoError(t, f.records.reserve(account, 10, 100), "the refusal above came from the exempt count")
}

// Committed exempt usage that would wrap the ordinary usage is refused.
func TestC18R58ReserveRefusesWrappingDestinationExempt(t *testing.T) {
	for name, exempt := range map[string]c18Usage{
		"count": {count: math.MaxUint64, rateEpoch: 10},
		"size":  {size: math.MaxUint64, rateEpoch: 10},
		"rate":  {rate: math.MaxUint64, rateEpoch: 10},
	} {
		t.Run(name, func(t *testing.T) {
			f, budget := c18ScopedOQ4(t, exempt)
			account, err := f.records.codec.state.systemAccount()
			require.NoError(t, err)
			err = f.records.reserve(account, 10, 100)
			require.ErrorIs(t, err, errScopedAdmission)
			require.Equal(t, vm.DRWADeterministic, vm.ClassOfDRWAError(err))
			require.Equal(t, budget, c18ScopedBudget(t, f))
		})
	}
}

// The withdrawal-exempt record read of reserve keeps its class: corrupt
// committed content is the deterministic refusal, a local read fault stays
// node-local with its cause, and pending work stays pending.
func TestC18R58ReserveWithdrawalExemptReadKeepsClass(t *testing.T) {
	f := qualScopedNew(t)
	qualRecordPut(t, f.store, scopedExemptKey(), []byte{1})
	account, err := f.records.codec.state.systemAccount()
	require.NoError(t, err)
	err = f.records.reserve(account, 10, 100)
	require.Same(t, errScopedAdmission, err)
	require.Equal(t, vm.DRWADeterministic, vm.ClassOfDRWAError(err))

	cause := errors.New("synthetic withdrawal-exempt store read")
	for _, tc := range []struct {
		name  string
		fault error
		class vm.DRWAErrorClass
	}{
		{"node-local", vm.DRWALocalRecordFault("withdrawal exempt", cause), vm.DRWANodeLocal},
		{"pending", vm.DRWAWorkPending(cause), vm.DRWAPending},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := qualScopedNew(t)
			before := c18ScopedBudget(t, f)
			account, err := f.records.codec.state.systemAccount()
			require.NoError(t, err)
			faulted := &c18ScopedAccount{UserAccountHandler: account, readKey: scopedExemptKey(), failRead: 1, readCause: tc.fault}
			err = f.records.reserve(faulted, 10, 100)
			require.Equal(t, 1, faulted.reads)
			require.ErrorIs(t, err, cause)
			require.NotErrorIs(t, err, errScopedAdmission, "a local fault is not the deterministic refusal")
			require.Equal(t, tc.class, vm.ClassOfDRWAError(err))
			require.Equal(t, before, c18ScopedBudget(t, f))
		})
	}
}

// A reservation larger than the remaining retained bytes is refused by the
// shared charging rule.
func TestC18R58ReserveRefusesBytesBeyondTheLimit(t *testing.T) {
	f := qualScopedNew(t)
	before := c18ScopedBudget(t, f)
	account, err := f.records.codec.state.systemAccount()
	require.NoError(t, err)
	err = f.records.reserve(account, 10, f.records.limits.retainedBytes-before.size+1)
	require.Same(t, errScopedAdmission, err)
	require.Equal(t, vm.DRWADeterministic, vm.ClassOfDRWAError(err))
	require.Equal(t, before, c18ScopedBudget(t, f))
	require.NoError(t, f.records.reserve(account, 10, f.records.limits.retainedBytes-before.size), "exactly the remaining bytes fit")
}

// retainAdmissionWith with the OQ4 switch on: the reserved withdrawal room is
// checked against the ordinary usage plus the exempt usage, and only the
// admission's own records are charged.
func TestC18R58RetainAdmissionCountsDestinationExempt(t *testing.T) {
	exempt := c18Usage{count: 4, size: 400, rateEpoch: 10, rate: 1}
	write := scopedAdmissionWrite{key: []byte("c18-admission-decision"), value: []byte("decision body")}
	reserved := scopedAdmissionWrite{key: []byte("c18-withdrawn-tombstone"), value: []byte("tombstone body")}
	room := uint64(len(reserved.key) + len(reserved.value))

	t.Run("read-only check writes nothing", func(t *testing.T) {
		f, budget := c18ScopedOQ4(t, exempt)
		account, err := f.records.codec.state.systemAccount()
		require.NoError(t, err)
		require.NoError(t, f.records.retainAdmissionWith(account, 10, false, reserved, write))
		require.Equal(t, budget, c18ScopedBudget(t, f))
		require.Empty(t, c18ScopedValue(t, f, write.key))
	})
	t.Run("applied", func(t *testing.T) {
		f, budget := c18ScopedOQ4(t, exempt)
		account, err := f.records.codec.state.systemAccount()
		require.NoError(t, err)
		require.NoError(t, f.records.retainAdmissionWith(account, 10, true, reserved, write))
		require.Equal(t, c18Usage{count: budget.count + 2, size: budget.size + uint64(len(write.key)+len(write.value)) + room,
			rateEpoch: 10, rate: 1}, c18ScopedBudget(t, f), "decision and reserved tombstone counted; exempt usage not charged")
		require.Equal(t, write.value, c18ScopedValue(t, f, write.key))
		require.Empty(t, c18ScopedValue(t, f, reserved.key), "the reservation writes no tombstone")
		require.Equal(t, c18UsageBytes(exempt), c18ScopedValue(t, f, []byte(scopedDestinationExemptKey)))
	})
	t.Run("exempt count leaves no room for the reservation", func(t *testing.T) {
		f, budget := c18ScopedOQ4(t, exempt)
		// The decision itself still fits (ordinary + exempt + 1); its
		// withdrawal reservation does not.
		f.records.limits.records = budget.count + exempt.count + 1
		account, err := f.records.codec.state.systemAccount()
		require.NoError(t, err)
		err = f.records.retainAdmissionWith(account, 10, true, reserved, write)
		require.Same(t, errScopedAdmission, err)
		require.Equal(t, vm.DRWADeterministic, vm.ClassOfDRWAError(err))
		require.Equal(t, budget, c18ScopedBudget(t, f))
		require.Empty(t, c18ScopedValue(t, f, write.key), "if anything does not fit, nothing is written")
		f.records.EnableOQ4DestinationExemptBudget = false
		require.NoError(t, f.records.retainAdmissionWith(account, 10, false, reserved, write), "the refusal came from the exempt count")
	})
	t.Run("exempt bytes leave no room for the reservation", func(t *testing.T) {
		f, budget := c18ScopedOQ4(t, exempt)
		f.records.limits.retainedBytes = budget.size + exempt.size + uint64(len(write.key)+len(write.value)) + room - 1
		account, err := f.records.codec.state.systemAccount()
		require.NoError(t, err)
		err = f.records.retainAdmissionWith(account, 10, true, reserved, write)
		require.Same(t, errScopedAdmission, err)
		require.Equal(t, budget, c18ScopedBudget(t, f))
		f.records.limits.retainedBytes++
		require.NoError(t, f.records.retainAdmissionWith(account, 10, false, reserved, write), "one more byte admits it")
	})
}

// The second exempt read of retainAdmissionWith is a store read of its own:
// its local fault keeps the cause and the node-local class, and a failed
// budget write is returned as the store reported it.
func TestC18R58RetainAdmissionStoreFaultsKeepCause(t *testing.T) {
	write := scopedAdmissionWrite{key: []byte("c18-admission-decision"), value: []byte("decision body")}
	reserved := scopedAdmissionWrite{key: []byte("c18-withdrawn-tombstone"), value: []byte("tombstone body")}
	cause := errors.New("synthetic destination-exempt store read")

	f, budget := c18ScopedOQ4(t, c18Usage{rateEpoch: 10})
	account, err := f.records.codec.state.systemAccount()
	require.NoError(t, err)
	faulted := &c18ScopedAccount{UserAccountHandler: account, readKey: []byte(scopedDestinationExemptKey), failRead: 2, readCause: cause}
	err = f.records.retainAdmissionWith(faulted, 10, true, reserved, write)
	require.Equal(t, 2, faulted.reads, "the charge read succeeded; the reservation read failed")
	require.ErrorIs(t, err, cause)
	require.ErrorIs(t, err, vm.ErrDRWAExecution)
	require.Equal(t, vm.DRWANodeLocal, vm.ClassOfDRWAError(err))
	require.Equal(t, budget, c18ScopedBudget(t, f))

	writeErr := errors.New("synthetic budget write fault")
	f, budget = c18ScopedOQ4(t, c18Usage{rateEpoch: 10})
	account, err = f.records.codec.state.systemAccount()
	require.NoError(t, err)
	failing := &c18ScopedAccount{UserAccountHandler: account, writeKey: []byte(scopedAdmissionPrefix + "budget"), writeErr: writeErr}
	err = f.records.retainAdmissionWith(failing, 10, true, reserved, write)
	require.Same(t, writeErr, err)
	require.Equal(t, budget, c18ScopedBudget(t, f), "the committed budget is unchanged")
}
