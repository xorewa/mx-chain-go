package drwa

import (
	"errors"
	"testing"

	vmcommon "github.com/multiversx/mx-chain-vm-common-go"
	"github.com/stretchr/testify/require"

	"github.com/multiversx/mx-chain-go/state"
)

// sp238ValueFaultStore fails a chosen read WITH the stored value: the
// account's RetrieveValue returns the value, its size and an error together.
// The store interface does not promise that a failed read returns nothing
// (Z3's second reading of the mutation table, registrationWithdrawalIngress.go
// L81 and L298), so a reader must refuse on the error itself.
type sp238ValueFaultStore struct {
	state.AccountsAdapter
	failure  error
	reads    int
	failRead int
}

type sp238ValueFaultAccount struct {
	state.UserAccountHandler
	store *sp238ValueFaultStore
}

func (a *sp238ValueFaultAccount) RetrieveValue(key []byte) ([]byte, uint32, error) {
	value, size, err := a.UserAccountHandler.RetrieveValue(key)
	a.store.reads++
	if err == nil && a.store.reads == a.store.failRead {
		return value, size, a.store.failure
	}
	return value, size, err
}

func (a *sp238ValueFaultAccount) AccountDataHandler() vmcommon.AccountDataHandler {
	return &sp238ValueFaultData{a.UserAccountHandler.(vmcommon.UserAccountHandler).AccountDataHandler(), a.store}
}

type sp238ValueFaultData struct {
	vmcommon.AccountDataHandler
	store *sp238ValueFaultStore
}

func (d *sp238ValueFaultData) RetrieveValue(key []byte) ([]byte, uint32, error) {
	value, size, err := d.AccountDataHandler.RetrieveValue(key)
	d.store.reads++
	if err == nil && d.store.reads == d.store.failRead {
		return value, size, d.store.failure
	}
	return value, size, err
}

func (s *sp238ValueFaultStore) wrap(account vmcommon.AccountHandler, err error) (vmcommon.AccountHandler, error) {
	if err != nil {
		return nil, err
	}
	user, ok := account.(state.UserAccountHandler)
	if !ok {
		return account, nil
	}
	return &sp238ValueFaultAccount{user, s}, nil
}

func (s *sp238ValueFaultStore) SaveAccount(account vmcommon.AccountHandler) error {
	if wrapped, ok := account.(*sp238ValueFaultAccount); ok {
		account = wrapped.UserAccountHandler
	}
	return s.AccountsAdapter.SaveAccount(account)
}

func (s *sp238ValueFaultStore) GetExistingAccount(address []byte) (vmcommon.AccountHandler, error) {
	return s.wrap(s.AccountsAdapter.GetExistingAccount(address))
}

func (s *sp238ValueFaultStore) LoadAccount(address []byte) (vmcommon.AccountHandler, error) {
	return s.wrap(s.AccountsAdapter.LoadAccount(address))
}

// Every read the withdrawal and the cancellation make inside their
// operation, failed once with the stored value returned beside the error: the
// operation never succeeds on it, nothing is withdrawn and the intent stays
// OPEN. The fault is armed only while the operation runs, so the reads counted
// are the operation's own.
func TestQualSP238WithdrawalAndCancellationRefuseAReadThatFailsWithItsValue(t *testing.T) {
	failure := errors.New("selected store fault with a value")
	run := func(w *sp238Withdrawal, name string, failRead int) (code vmcommon.ReturnCode, runErr, captured error, reads int) {
		operation := w.w.candidate.operations.run[name]
		native := w.w.store.qualNativeStore
		w.w.candidate.operations.run[name] = func(call LeaseOperationCall) (*vmcommon.VMOutput, error) {
			original := native.AccountsAdapter
			fault := &sp238ValueFaultStore{AccountsAdapter: original, failure: failure, failRead: failRead}
			native.AccountsAdapter = fault
			defer func() { native.AccountsAdapter, reads = original, fault.reads }()
			var output *vmcommon.VMOutput
			output, captured = operation(call)
			return output, captured
		}
		code, runErr = w.run()
		return code, runErr, captured, reads
	}

	probe := sp238WithdrawalNew(t, 0, nil, nil)
	probe.arm(3000000)
	code, runErr, _, reads := run(probe, AdmissionWithdrawalFunctionName, 0)
	require.NoError(t, runErr)
	require.Equal(t, vmcommon.Ok, code, "control: the wrapped store without a fault")
	require.Greater(t, reads, 3, "the operation's reads go through the wrapped store")
	for n := 1; n <= reads; n++ {
		w := sp238WithdrawalNew(t, 0, nil, nil)
		w.arm(3000000)
		code, runErr, captured, _ := run(w, AdmissionWithdrawalFunctionName, n)
		require.False(t, runErr == nil && code == vmcommon.Ok, "withdrawal, read %d of %d", n, reads)
		require.Error(t, captured, "withdrawal, read %d of %d", n, reads)
		require.Empty(t, w.withdrawn(), "withdrawal, read %d of %d", n, reads)
	}
	t.Logf("SP2-38_VALUE_FAULTS withdrawal: %d reads, each refused", reads)

	open := sp238CancellationNew(t, 0, nil, nil)
	open.armCancellation(3000000)
	code, runErr, _, reads = run(open, IntentCancellationFunctionName, 0)
	require.NoError(t, runErr)
	require.Equal(t, vmcommon.Ok, code, "control: the wrapped store without a fault")
	require.Equal(t, "CANCELLED", open.status())
	require.Greater(t, reads, 3)
	for n := 1; n <= reads; n++ {
		c := sp238CancellationNew(t, 0, nil, nil)
		c.armCancellation(3000000)
		before := c.stored()
		code, runErr, captured, _ := run(c, IntentCancellationFunctionName, n)
		require.False(t, runErr == nil && code == vmcommon.Ok, "cancellation, read %d of %d", n, reads)
		require.Error(t, captured, "cancellation, read %d of %d", n, reads)
		require.Equal(t, before, c.stored(), "cancellation, read %d of %d", n, reads)
	}
	t.Logf("SP2-38_VALUE_FAULTS cancellation: %d reads, each refused", reads)
}

// registrationWithdrawalIngress.go L153 (same second reading: "cannot
// tell"): a withdrawal whose owner or programme cannot form a scope is
// refused BY the scope's own error, not by a later check on a scope that was
// never formed.
func TestQualSP238WithdrawalWithoutAScopeIsRefusedByTheScope(t *testing.T) {
	for label, arguments := range map[string]func(o, p, i, v []byte) [][]byte{
		"no owner":             func(o, p, i, v []byte) [][]byte { return [][]byte{nil, p, i, v} },
		"an owner of 31 bytes": func(o, p, i, v []byte) [][]byte { return [][]byte{o[:31], p, i, v} },
		"no programme":         func(o, p, i, v []byte) [][]byte { return [][]byte{o, nil, i, v} },
	} {
		w := sp238WithdrawalWith(t, nil, arguments)
		w.arm(3000000)
		code, err := sp238Captured(t, w, AdmissionWithdrawalFunctionName)
		require.Equal(t, vmcommon.UserError, code, label)
		require.ErrorIs(t, err, ErrRegistrationIngress, label)
		require.ErrorIs(t, err, errScopedAdmission, label)
		require.Empty(t, w.withdrawn(), label)
	}
}
