package drwa

import (
	"bytes"
	"errors"
	"testing"

	"github.com/multiversx/mx-chain-core-go/core"
	"github.com/multiversx/mx-chain-core-go/hashing/blake2b"
	"github.com/multiversx/mx-chain-core-go/marshal"
	"github.com/multiversx/mx-chain-go/state"
	"github.com/multiversx/mx-chain-go/vm"
	vmcommon "github.com/multiversx/mx-chain-vm-common-go"
	"github.com/stretchr/testify/require"
)

// The fault layer keeps the real AccountsDB, trie and system account in use.
// It fails only the selected native read after the real read has reached its
// backing state; it does not supply an error class or substitute record bytes.
type y10NativeReadFaultAccounts struct {
	state.AccountsAdapter
	rootAt, rootCalls    int
	rootFault, readFault error
}

func (a *y10NativeReadFaultAccounts) RootHash() ([]byte, error) {
	a.rootCalls++
	root, err := a.AccountsAdapter.RootHash()
	if err != nil {
		return nil, err
	}
	if a.rootFault != nil && a.rootCalls == a.rootAt {
		return nil, a.rootFault
	}
	return root, nil
}

func (a *y10NativeReadFaultAccounts) GetExistingAccount(address []byte) (vmcommon.AccountHandler, error) {
	account, err := a.AccountsAdapter.GetExistingAccount(address)
	if err != nil || a.readFault == nil || !bytes.Equal(address, core.SystemAccountAddress) {
		return account, err
	}
	return &y10NativeReadFaultUser{UserAccountHandler: account.(state.UserAccountHandler), cause: a.readFault}, nil
}

type y10NativeReadFaultUser struct {
	state.UserAccountHandler
	cause error
}

func (u *y10NativeReadFaultUser) RetrieveValue(key []byte) ([]byte, uint32, error) {
	_, _, err := u.UserAccountHandler.RetrieveValue(key)
	if err != nil {
		return nil, 0, err
	}
	return nil, 0, u.cause
}

func y10RequireNativeReadClass(t *testing.T, err, cause error) {
	t.Helper()
	require.ErrorIs(t, err, cause)
	require.ErrorIs(t, err, vm.ErrDRWAExecution)
	require.Equal(t, vm.DRWANodeLocal, vm.ClassOfDRWAError(err))
}

func TestQualY10ActivationPreflightNativeReadFaultClasses(t *testing.T) {
	t.Run("CS01 first root", func(t *testing.T) {
		store := qualRegistrationStore(t, 0)
		root, err := store.RootHash()
		require.NoError(t, err)
		journal := store.JournalLen()
		cause := errors.New("native trie root read fault at first preflight stamp")
		fault := &y10NativeReadFaultAccounts{AccountsAdapter: store, rootAt: 1, rootFault: cause}
		reads, err := newActivationPreflightReads(fault)
		require.Nil(t, reads)
		y10RequireNativeReadClass(t, err, cause)
		after, err := store.RootHash()
		require.NoError(t, err)
		require.Equal(t, root, after)
		require.Equal(t, journal, store.JournalLen())
	})
	t.Run("CS02 second root", func(t *testing.T) {
		store := qualRegistrationStore(t, 0)
		cause := errors.New("native trie root read fault at second preflight stamp")
		fault := &y10NativeReadFaultAccounts{AccountsAdapter: store, rootAt: 2, rootFault: cause}
		reads, err := newActivationPreflightReads(fault)
		require.NoError(t, err)
		require.NotNil(t, reads)
		y10RequireNativeReadClass(t, reads.unchanged(), cause)
	})
	t.Run("CS03 system account item", func(t *testing.T) {
		store := qualRegistrationStore(t, 0)
		cause := errors.New("native system account trie read fault")
		fault := &y10NativeReadFaultAccounts{AccountsAdapter: store, readFault: cause}
		reads, err := newActivationPreflightReads(fault)
		require.NoError(t, err)
		codec, err := newRegistrationRecords(fault, &marshal.GogoProtoMarshalizer{}, blake2b.NewBlake2b(), 4096)
		require.NoError(t, err)
		account, err := fault.GetExistingAccount(core.SystemAccountAddress)
		require.NoError(t, err)
		read, err := reads.readFor(codec, account.(state.UserAccountHandler))
		require.NoError(t, err)
		value, err := read([]byte(registryCountKey))
		require.Nil(t, value)
		y10RequireNativeReadClass(t, err, cause)
	})
}

func TestQualY10CurrentLocalNativeReadFaultClasses(t *testing.T) {
	t.Run("CS04 root stamp", func(t *testing.T) {
		f := qualCurrentLocalNew(t)
		cause := errors.New("current dependency native trie root fault")
		fault := &y10NativeReadFaultAccounts{AccountsAdapter: f.store, rootAt: 1, rootFault: cause}
		f.r.codec.state.accounts = fault
		stamp, err := f.r.stamp()
		require.Empty(t, stamp.root)
		y10RequireNativeReadClass(t, err, cause)
	})
	t.Run("CS05 system account item", func(t *testing.T) {
		f := qualCurrentLocalNew(t)
		cause := errors.New("current dependency native system account read fault")
		fault := &y10NativeReadFaultAccounts{AccountsAdapter: f.store, readFault: cause}
		f.r.codec.state.accounts = fault
		value, err := f.r.read(f.pointerKey)
		require.Nil(t, value)
		y10RequireNativeReadClass(t, err, cause)
	})
}

func TestQualY10ReadOnlyNativeStateRootFaultClasses(t *testing.T) {
	for _, at := range []int{1, 2} {
		t.Run(map[int]string{1: "before callback", 2: "after callback"}[at], func(t *testing.T) {
			store := qualRegistrationStore(t, 0)
			cause := errors.New("read-only native state trie root fault")
			fault := &y10NativeReadFaultAccounts{AccountsAdapter: store, rootAt: at, rootFault: cause}
			called := false
			err := verifyReadOnlyNativeState([]state.AccountsAdapter{fault}, func() error {
				called = true
				return nil
			}, errCurrentLifecycle)
			require.Equal(t, at == 2, called)
			y10RequireNativeReadClass(t, err, cause)
		})
	}
}

func TestQualY10ActivationIngressDirectNativeReadFaultClass(t *testing.T) {
	store := qualRegistrationStore(t, 0)
	cause := errors.New("activation direct native account read fault")
	fault := &y10NativeReadFaultAccounts{AccountsAdapter: store, readFault: cause}
	account, err := fault.GetExistingAccount(core.SystemAccountAddress)
	require.NoError(t, err)
	value, err := activationLocalValue(account.(state.UserAccountHandler), []byte(registryCountKey))
	require.Nil(t, value)
	y10RequireNativeReadClass(t, err, cause)
}

func TestQualY10LocalDependencyGateReplicaNativeReadFaultClass(t *testing.T) {
	store := qualRegistrationStore(t, 0)
	cause := errors.New("local dependency replica native account read fault")
	fault := &y10NativeReadFaultAccounts{AccountsAdapter: store, readFault: cause}
	gate, _ := sp226Gate(t, fault)
	account, value, err := gate.replica([]byte(currentLocalPointerPrefix))
	require.Nil(t, account)
	require.Nil(t, value)
	y10RequireNativeReadClass(t, err, cause)
}

func TestQualY10CurrentLocalMalformedCommittedPointerStaysDeterministic(t *testing.T) {
	f := qualCurrentLocalNew(t)
	qualRecordPut(t, f.store, f.pointerKey, []byte("malformed committed current pointer"))
	root, err := f.store.RootHash()
	require.NoError(t, err)
	journal := f.store.JournalLen()
	view, err := f.r.resolve(f.token, 7, f.hash)
	require.Nil(t, view)
	require.Error(t, err)
	require.Equal(t, vm.DRWADeterministic, vm.ClassOfDRWAError(err))
	require.NotErrorIs(t, err, vm.ErrDRWAExecution)
	after, rootErr := f.store.RootHash()
	require.NoError(t, rootErr)
	require.Equal(t, root, after)
	require.Equal(t, journal, f.store.JournalLen())
}
