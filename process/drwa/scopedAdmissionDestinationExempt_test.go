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

func TestY08DestinationExemptPostDebitAndOwnAdmission(t *testing.T) {
	f := qualScopedNew(t)
	f.records.EnableOQ4DestinationExemptBudget = true // synthetic test only; production default is off
	f.records.limits.records = 3
	genesis := make([]byte, 32)
	qualRecordPut(t, f.store, []byte(scopedDestinationExemptKey), genesis)
	account, err := f.records.codec.state.systemAccount()
	require.NoError(t, err)
	budget, _, err := account.RetrieveValue([]byte(scopedAdmissionPrefix + "budget"))
	require.NoError(t, err)
	binary.BigEndian.PutUint64(budget, 3)
	binary.BigEndian.PutUint64(budget[8:], binary.BigEndian.Uint64(budget[8:])+uint64(len(scopedDestinationExemptKey)+32))
	qualRecordPut(t, f.store, []byte(scopedAdmissionPrefix+"budget"), budget)
	account, err = f.records.codec.state.systemAccount()
	require.NoError(t, err)
	key := []byte(recipientPendingPrefix + "synthetic-effect")
	value := []byte("synthetic terminal-slot record")
	require.NoError(t, f.records.retainDestinationExempt(account, 10, scopedAdmissionWrite{key: key, value: value}),
		"post-debit obligation cannot be dropped at full count")
	account, err = f.records.codec.state.systemAccount()
	require.NoError(t, err)
	stored, _, err := account.RetrieveValue([]byte(scopedDestinationExemptKey))
	require.NoError(t, err)
	require.Equal(t, uint64(1), binary.BigEndian.Uint64(stored))
	require.Equal(t, uint64(len(key)+len(value)), binary.BigEndian.Uint64(stored[8:]))
	require.Equal(t, uint64(1), binary.BigEndian.Uint64(stored[24:]))
	require.Error(t, f.records.admitsRecords(account, 10, false, scopedAdmissionWrite{key: []byte("own"), value: []byte("new")}),
		"own pre-debit admission sees exempt count")
	f.records.limits.records = 100
	f.records.limits.retainedBytes = binary.BigEndian.Uint64(budget[8:]) + uint64(len(key)+len(value))
	require.Error(t, f.records.admitsRecords(account, 10, false, scopedAdmissionWrite{key: []byte("own"), value: []byte("new")}),
		"own pre-debit admission sees exempt bytes")
	f.records.limits.retainedBytes = 1 << 20
	f.records.limits.newRecordsPerEpoch = 1
	require.Error(t, f.records.admitsRecords(account, 10, false, scopedAdmissionWrite{key: []byte("own"), value: []byte("new")}),
		"own pre-debit admission sees exempt epoch rate")
	// Missing or malformed committed content keeps the entry-115 refusal.
	bad := *f.records
	bad.EnableOQ4DestinationExemptBudget = true
	_, err = bad.readDestinationExempt(func([]byte) ([]byte, error) { return nil, nil }, 10)
	require.ErrorIs(t, err, errScopedAdmission)
	require.Equal(t, vm.DRWADeterministic, vm.ClassOfDRWAError(err))
	_, err = bad.readDestinationExempt(func([]byte) ([]byte, error) { return []byte{1}, nil }, 10)
	require.ErrorIs(t, err, errScopedAdmission)
	require.Equal(t, vm.DRWADeterministic, vm.ClassOfDRWAError(err))
	later := make([]byte, 32)
	binary.BigEndian.PutUint64(later[16:], 11)
	_, err = bad.readDestinationExempt(func([]byte) ([]byte, error) { return later, nil }, 10)
	require.ErrorIs(t, err, errScopedAdmission)
	require.Equal(t, vm.DRWADeterministic, vm.ClassOfDRWAError(err))
	qualRecordPut(t, f.store, []byte(scopedDestinationExemptKey), []byte{1})
	account, err = f.records.codec.state.systemAccount()
	require.NoError(t, err)
	err = f.records.admitsRecords(account, 10, false, scopedAdmissionWrite{key: []byte("own"), value: []byte("new")})
	require.Equal(t, vm.DRWADeterministic, vm.ClassOfDRWAError(err), "own admission refuses corrupt committed content")
	before, err := f.records.codec.state.accounts.RootHash()
	require.NoError(t, err)
	err = f.records.retainDestinationExempt(account, 10, scopedAdmissionWrite{key: []byte(recipientPendingPrefix + "other"), value: []byte("pending")})
	require.Equal(t, vm.DRWADeterministic, vm.ClassOfDRWAError(err), "post-debit retention refuses corrupt committed content")
	after, rootErr := f.records.codec.state.accounts.RootHash()
	require.NoError(t, rootErr)
	require.Equal(t, before, after, "malformed exempt state commits no new record")
}

type destinationExemptReadFault struct {
	state.UserAccountHandler
	cause error
	hit   *bool
}

func (a *destinationExemptReadFault) RetrieveValue(key []byte) ([]byte, uint32, error) {
	if bytes.Equal(key, []byte(scopedDestinationExemptKey)) {
		*a.hit = true
		return nil, 0, a.cause
	}
	return a.UserAccountHandler.RetrieveValue(key)
}

func TestY04DestinationExemptRetainPreservesReadFaultClass(t *testing.T) {
	for _, tc := range []struct {
		name  string
		wrap  func(error) error
		class vm.DRWAErrorClass
	}{
		{"node-local", func(cause error) error { return vm.DRWALocalRecordFault("synthetic destination read", cause) }, vm.DRWANodeLocal},
		{"pending", vm.DRWAWorkPending, vm.DRWAPending},
		{"unclassified read", func(cause error) error { return cause }, vm.DRWANodeLocal},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := qualScopedNew(t)
			f.records.EnableOQ4DestinationExemptBudget = true // synthetic fixture only
			qualRecordPut(t, f.store, []byte(scopedDestinationExemptKey), make([]byte, 32))
			account, err := f.records.codec.state.systemAccount()
			require.NoError(t, err)
			budget, _, err := account.RetrieveValue([]byte(scopedAdmissionPrefix + "budget"))
			require.NoError(t, err)
			binary.BigEndian.PutUint64(budget, 3)
			binary.BigEndian.PutUint64(budget[8:], binary.BigEndian.Uint64(budget[8:])+uint64(len(scopedDestinationExemptKey)+32))
			qualRecordPut(t, f.store, []byte(scopedAdmissionPrefix+"budget"), budget)
			account, err = f.records.codec.state.systemAccount()
			require.NoError(t, err)
			cause := errors.New("synthetic destination-exempt storage read")
			hit := false
			faulted := &destinationExemptReadFault{UserAccountHandler: account, cause: tc.wrap(cause), hit: &hit}
			err = f.records.retainDestinationExempt(faulted, 10, scopedAdmissionWrite{key: []byte("synthetic-effect"), value: []byte("retained")})
			require.True(t, hit, "the fault came from the destination-exempt read")
			require.ErrorIs(t, err, cause)
			require.Equal(t, tc.class, vm.ClassOfDRWAError(err))
		})
	}
}

// These are the actual post-debit retention decisions. In particular an
// existing record does not consume a second exempt slot, and an exhausted
// counter cannot wrap and admit another record.
func TestY04DestinationExemptRetainAccountingOutcomes(t *testing.T) {
	for _, tc := range []struct {
		name      string
		usage     [4]uint64
		prior     []byte
		wantError bool
		wantCount uint64
		wantSize  uint64
		wantRate  uint64
	}{
		{name: "new obligation", wantCount: 1, wantSize: uint64(len("synthetic-effect") + len("retained")), wantRate: 1},
		{name: "existing obligation", prior: []byte("retained"), wantCount: 0, wantSize: 0, wantRate: 0},
		{name: "different prior length", prior: []byte("different length"), wantError: true},
		{name: "count exhausted", usage: [4]uint64{math.MaxUint64, 0, 10, 0}, wantError: true},
		{name: "bytes exhausted", usage: [4]uint64{0, math.MaxUint64, 10, 0}, wantError: true},
		{name: "rate exhausted", usage: [4]uint64{0, 0, 10, math.MaxUint64}, wantError: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := qualScopedNew(t)
			f.records.EnableOQ4DestinationExemptBudget = true // synthetic fixture only
			key := []byte("synthetic-effect")
			value := []byte("retained")
			usage := make([]byte, 32)
			for i, part := range tc.usage {
				binary.BigEndian.PutUint64(usage[i*8:], part)
			}
			qualRecordPut(t, f.store, []byte(scopedDestinationExemptKey), usage)
			if len(tc.prior) != 0 {
				qualRecordPut(t, f.store, key, tc.prior)
			}
			account, err := f.records.codec.state.systemAccount()
			require.NoError(t, err)
			budget, _, err := account.RetrieveValue([]byte(scopedAdmissionPrefix + "budget"))
			require.NoError(t, err)
			binary.BigEndian.PutUint64(budget, 3)
			binary.BigEndian.PutUint64(budget[8:], binary.BigEndian.Uint64(budget[8:])+uint64(len(scopedDestinationExemptKey)+32))
			qualRecordPut(t, f.store, []byte(scopedAdmissionPrefix+"budget"), budget)
			account, err = f.records.codec.state.systemAccount()
			require.NoError(t, err)
			err = f.records.retainDestinationExempt(account, 10, scopedAdmissionWrite{key: key, value: value})
			if tc.wantError {
				require.Error(t, err)
			} else {
				require.NoError(t, err)
			}
			account, err = f.records.codec.state.systemAccount()
			require.NoError(t, err)
			stored, _, err := account.RetrieveValue([]byte(scopedDestinationExemptKey))
			require.NoError(t, err)
			if tc.wantError {
				require.Equal(t, usage, stored, "refusal leaves accounting unchanged")
			} else {
				require.Equal(t, tc.wantCount, binary.BigEndian.Uint64(stored))
				require.Equal(t, tc.wantSize, binary.BigEndian.Uint64(stored[8:]))
				require.Equal(t, tc.wantRate, binary.BigEndian.Uint64(stored[24:]))
			}
		})
	}
}

type y04ExemptReadFault struct {
	state.UserAccountHandler
	key   []byte
	cause error
}

func (a *y04ExemptReadFault) RetrieveValue(key []byte) ([]byte, uint32, error) {
	if bytes.Equal(key, a.key) {
		return nil, 0, a.cause
	}
	return a.UserAccountHandler.RetrieveValue(key)
}

func y04ExemptReady(t *testing.T) (*qualScopedFixture, state.UserAccountHandler) {
	t.Helper()
	f := qualScopedNew(t)
	f.records.EnableOQ4DestinationExemptBudget = true // synthetic fixture only
	qualRecordPut(t, f.store, []byte(scopedDestinationExemptKey), make([]byte, 32))
	account, err := f.records.codec.state.systemAccount()
	require.NoError(t, err)
	budget, _, err := account.RetrieveValue([]byte(scopedAdmissionPrefix + "budget"))
	require.NoError(t, err)
	binary.BigEndian.PutUint64(budget, 3)
	binary.BigEndian.PutUint64(budget[8:], binary.BigEndian.Uint64(budget[8:])+uint64(len(scopedDestinationExemptKey)+32))
	qualRecordPut(t, f.store, []byte(scopedAdmissionPrefix+"budget"), budget)
	account, err = f.records.codec.state.systemAccount()
	require.NoError(t, err)
	return f, account
}

func TestY04DestinationExemptRetainRefusesCorruptionAndWriteFaults(t *testing.T) {
	write := scopedAdmissionWrite{key: []byte("synthetic-effect"), value: []byte("retained")}
	t.Run("disabled", func(t *testing.T) {
		f, account := y04ExemptReady(t)
		f.records.EnableOQ4DestinationExemptBudget = false
		require.ErrorIs(t, f.records.retainDestinationExempt(account, 10, write), errScopedAdmission)
	})
	t.Run("empty obligation", func(t *testing.T) {
		f, account := y04ExemptReady(t)
		require.ErrorIs(t, f.records.retainDestinationExempt(account, 10, scopedAdmissionWrite{}), errScopedAdmission)
	})
	t.Run("budget malformed", func(t *testing.T) {
		f, _ := y04ExemptReady(t)
		qualRecordPut(t, f.store, []byte(scopedAdmissionPrefix+"budget"), []byte{1})
		account, err := f.records.codec.state.systemAccount()
		require.NoError(t, err)
		require.ErrorIs(t, f.records.retainDestinationExempt(account, 10, write), errScopedAdmission)
	})
	t.Run("withdrawal exempt malformed", func(t *testing.T) {
		f, _ := y04ExemptReady(t)
		qualRecordPut(t, f.store, scopedExemptKey(), []byte{1})
		account, err := f.records.codec.state.systemAccount()
		require.NoError(t, err)
		require.ErrorIs(t, f.records.retainDestinationExempt(account, 10, write), errScopedAdmission)
	})
	t.Run("destination exempt malformed", func(t *testing.T) {
		f, _ := y04ExemptReady(t)
		qualRecordPut(t, f.store, []byte(scopedDestinationExemptKey), []byte{1})
		account, err := f.records.codec.state.systemAccount()
		require.NoError(t, err)
		got := f.records.retainDestinationExempt(account, 10, write)
		require.ErrorIs(t, got, errScopedAdmission)
		require.Equal(t, vm.DRWADeterministic, vm.ClassOfDRWAError(got))
	})
	t.Run("destination exempt epoch ahead", func(t *testing.T) {
		f, _ := y04ExemptReady(t)
		usage := make([]byte, 32)
		binary.BigEndian.PutUint64(usage[16:], 11)
		qualRecordPut(t, f.store, []byte(scopedDestinationExemptKey), usage)
		account, err := f.records.codec.state.systemAccount()
		require.NoError(t, err)
		got := f.records.retainDestinationExempt(account, 10, write)
		require.Equal(t, vm.DRWADeterministic, vm.ClassOfDRWAError(got))
	})
	t.Run("prior read fault", func(t *testing.T) {
		f, account := y04ExemptReady(t)
		cause := errors.New("synthetic prior read failure")
		got := f.records.retainDestinationExempt(&y04ExemptReadFault{account, write.key, cause}, 10, write)
		require.ErrorIs(t, got, cause)
	})
	for _, key := range [][]byte{write.key, []byte(scopedDestinationExemptKey)} {
		t.Run(string(key)+" write fault", func(t *testing.T) {
			f, account := y04ExemptReady(t)
			cause := errors.New("synthetic retained write failure")
			got := f.records.retainDestinationExempt(&qualScopedKeyFault{account, key, cause}, 10, write)
			require.ErrorIs(t, got, cause)
		})
	}
}
