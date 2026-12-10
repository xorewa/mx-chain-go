package drwa

import (
	"bytes"
	"errors"
	"testing"

	"github.com/multiversx/mx-chain-go/state"
	vmcommon "github.com/multiversx/mx-chain-vm-common-go"
	"github.com/stretchr/testify/require"
)

// The actual ingress constructor and native containment constructor share
// the exact store. This is local binding, not installation or admission.
func TestQualBaseSP221ConsentIngressExactStoreBinding(t *testing.T) {
	accounts := qualRegistrationStore(t, 0)
	other := qualRegistrationStore(t, 0)
	root, err := accounts.RootHash()
	require.NoError(t, err)
	otherRoot, err := other.RootHash()
	require.NoError(t, err)
	require.Equal(t, root, otherRoot)
	require.NotSame(t, accounts, other)
	owner, err := newNativeRollbackContainment(accounts)
	require.NoError(t, err)
	args := ArgsPrivilegedConsentIngress{
		Accounts: accounts, Containment: owner, Domain: []byte("local constructor fixture"),
		AddressLength: 32, MaxFieldBytes: 256, Epoch: func() uint32 { return 3 }, Gas: 10,
		References: &qualConsentReferences{err: ErrPrivilegedConsent},
	}
	candidate, err := NewPrivilegedConsentIngress(args)
	require.NoError(t, err)
	require.Same(t, accounts, candidate.accounts)
	require.Same(t, owner, candidate.containment)

	wrong := args
	wrong.Accounts = other
	refused, err := NewPrivilegedConsentIngress(wrong)
	require.ErrorIs(t, err, errNativePersistenceReceipt)
	require.Nil(t, refused)
	unbound, err := NewRollbackContainment(accounts)
	require.NoError(t, err)
	wrong = args
	wrong.Containment = unbound
	refused, err = NewPrivilegedConsentIngress(wrong)
	require.ErrorIs(t, err, errNativePersistenceReceipt)
	require.Nil(t, refused)

	// Inert ordinary storage operation tests the same owner's journal
	// restoration, without invoking any consent endpoint or supplier.
	marker := bytes.Repeat([]byte{9}, 32)
	fault := errors.New("local ordinary storage operation refused")
	calls := 0
	err = owner.Execute(func() (*vmcommon.VMOutput, error) {
		calls++
		busy, e := NewPrivilegedConsentIngress(args)
		require.ErrorIs(t, e, ErrExecutionBusy)
		require.Nil(t, busy)
		a, e := accounts.LoadAccount(marker)
		require.NoError(t, e)
		require.NoError(t, a.(state.UserAccountHandler).SaveKeyValue([]byte("ordinary-fixture"), []byte("staged")))
		require.NoError(t, accounts.SaveAccount(a))
		require.Positive(t, accounts.JournalLen())
		return nil, fault
	})
	require.Same(t, fault, err)
	require.Equal(t, 1, calls)
	for _, store := range []*qualNativeStore{accounts, other} {
		after, e := store.RootHash()
		require.NoError(t, e)
		require.Equal(t, root, after)
		require.Zero(t, store.JournalLen())
	}
	again, err := NewPrivilegedConsentIngress(args)
	require.NoError(t, err)
	require.Same(t, candidate.containment, again.containment)
	require.Same(t, candidate.accounts, again.accounts)
}
