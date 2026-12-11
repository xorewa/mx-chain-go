package drwa

import (
	"testing"

	"github.com/multiversx/mx-chain-go/state"
	stateMock "github.com/multiversx/mx-chain-go/testscommon/state"
	"github.com/stretchr/testify/require"
)

// Construction-only fixture: no dispatch, transaction, account read, account
// mutation, real storage or authorization operation occurs.
func TestQualSP230IngressConstructionUsesExistingOwner(t *testing.T) {
	accounts := &stateMock.AccountsStub{}
	other := &stateMock.AccountsStub{}
	owner := &RollbackContainment{nativeOwned: true, stores: []state.AccountsAdapter{other, accounts}}
	args := ArgsPrivilegedConsentIngress{
		Accounts: accounts, Containment: owner, Domain: []byte("fixture-domain"),
		AddressLength: 32, MaxFieldBytes: 256, Reserved: [][]byte{[]byte("fixture-reserved")},
		Epoch: func() uint32 { return 3 }, Gas: 10, References: qualConsentReferenceFixture(),
	}
	candidate, err := NewPrivilegedConsentIngress(args)
	require.NoError(t, err)
	require.Same(t, accounts, candidate.accounts)
	require.Same(t, owner, candidate.containment)
	require.Same(t, args.References, candidate.references)
	require.Equal(t, args.Domain, candidate.domain)
	require.Equal(t, args.AddressLength, candidate.addressLength)
	require.Equal(t, args.MaxFieldBytes, candidate.maxFieldBytes)
	require.Equal(t, args.Gas, candidate.gas)
	require.Equal(t, uint32(3), candidate.epoch())
	require.Equal(t, args.Reserved, candidate.reserved)
	args.Domain[0] = 'X'
	args.Reserved[0][0] = 'X'
	require.Equal(t, []byte("fixture-domain"), candidate.domain)
	require.Equal(t, [][]byte{[]byte("fixture-reserved")}, candidate.reserved)
}

// Missing or incompatible construction dependencies are ordinary precondition
// failures, without executing any endpoint or native transaction.
func TestQualSP230IngressConstructionRequiresReadyOwner(t *testing.T) {
	accounts := &stateMock.AccountsStub{}
	valid := ArgsPrivilegedConsentIngress{
		Accounts: accounts, Containment: &RollbackContainment{nativeOwned: true, stores: []state.AccountsAdapter{accounts}},
		Domain: []byte("fixture-domain"), AddressLength: 32, MaxFieldBytes: 256,
		Epoch: func() uint32 { return 3 }, Gas: 10, References: qualConsentReferenceFixture(),
	}
	for _, fixture := range []struct {
		name string
		edit func(*ArgsPrivilegedConsentIngress)
		want error
	}{
		{"missing store", func(v *ArgsPrivilegedConsentIngress) { v.Accounts = nil }, ErrPrivilegedConsent},
		{"missing owner", func(v *ArgsPrivilegedConsentIngress) { v.Containment = nil }, ErrPrivilegedConsent},
		{"standalone owner", func(v *ArgsPrivilegedConsentIngress) {
			v.Containment = &RollbackContainment{stores: []state.AccountsAdapter{accounts}}
		}, errNativePersistenceReceipt},
		{"different owner store", func(v *ArgsPrivilegedConsentIngress) {
			v.Containment = &RollbackContainment{nativeOwned: true, stores: []state.AccountsAdapter{&stateMock.AccountsStub{}}}
		}, errNativePersistenceReceipt},
		{"closed owner", func(v *ArgsPrivilegedConsentIngress) {
			v.Containment = &RollbackContainment{nativeOwned: true, closed: true, stores: []state.AccountsAdapter{accounts}}
		}, ErrExecutionClosed},
		{"missing configuration", func(v *ArgsPrivilegedConsentIngress) { v.Domain = nil }, ErrPrivilegedConsent},
	} {
		t.Run(fixture.name, func(t *testing.T) {
			args := valid
			fixture.edit(&args)
			candidate, err := NewPrivilegedConsentIngress(args)
			require.ErrorIs(t, err, fixture.want)
			require.Nil(t, candidate)
		})
	}
	construct := func(owner *RollbackContainment) (*PrivilegedConsentCandidate, error) {
		return NewPrivilegedConsentCandidate(accounts, owner, valid.Domain, valid.AddressLength,
			valid.MaxFieldBytes, nil, valid.Epoch, valid.Gas, valid.References)
	}
	candidate, err := construct(&RollbackContainment{stores: []state.AccountsAdapter{accounts}})
	require.NoError(t, err)
	require.NotNil(t, candidate)
	candidate, err = construct(&RollbackContainment{stores: []state.AccountsAdapter{&stateMock.AccountsStub{}}})
	require.ErrorIs(t, err, ErrPrivilegedConsent)
	require.Nil(t, candidate)
	candidate, err = construct(&RollbackContainment{closed: true, stores: []state.AccountsAdapter{accounts}})
	require.ErrorIs(t, err, ErrExecutionClosed)
	require.Nil(t, candidate)
}
