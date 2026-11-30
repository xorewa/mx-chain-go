package drwa

import (
	"errors"
	"testing"

	"github.com/multiversx/mx-chain-core-go/core"
	"github.com/multiversx/mx-chain-core-go/marshal"
	vmcommon "github.com/multiversx/mx-chain-vm-common-go"
	"github.com/stretchr/testify/require"

	"github.com/multiversx/mx-chain-go/state"
)

// sp238NotNative is a state account that is not a native (vmcommon) user
// account: it has the state interface's methods only.
type sp238NotNative struct{ state.UserAccountHandler }

// sp238FailingAccounts fails every account load once armed, or hands out
// accounts that are not native ones.
type sp238FailingAccounts struct {
	state.AccountsAdapter
	fail      error
	notNative bool
}

func (a *sp238FailingAccounts) wrap(account vmcommon.AccountHandler, err error) (vmcommon.AccountHandler, error) {
	if err != nil || !a.notNative {
		return account, err
	}
	return &sp238NotNative{account.(state.UserAccountHandler)}, nil
}

func (a *sp238FailingAccounts) LoadAccount(address []byte) (vmcommon.AccountHandler, error) {
	if a.fail != nil {
		return nil, a.fail
	}
	return a.wrap(a.AccountsAdapter.LoadAccount(address))
}

func (a *sp238FailingAccounts) GetExistingAccount(address []byte) (vmcommon.AccountHandler, error) {
	if a.fail != nil {
		return nil, a.fail
	}
	return a.wrap(a.AccountsAdapter.GetExistingAccount(address))
}

// The shard's binding source when its own store cannot be read (coverage of
// changed functions on 11a2f259ab: VerifyAdminEffect 24 of 27): a readiness
// leg it would admit is refused, with the store's error as the cause - an
// unreadable state is never "not a member" and never an admission.
func TestQualSP238BindingSourceRefusesALegWhenItsStoreCannotBeRead(t *testing.T) {
	w := sp238DriversNew(t)
	s := w.shards[0]
	accounts := &sp238FailingAccounts{AccountsAdapter: s.store}
	source, err := NewRegistrationBindingSource(accounts, &marshal.GogoProtoMarshalizer{}, s.f.reader.accounts.args.Hasher, 4096)
	require.NoError(t, err)
	token, family := []byte(sp232Token), []byte(core.SemiFungibleESDT)
	leg := AdminEffect{Operation: "DRWAApplyTokenAdmin", Binding: "PREPARED_CEB", Epoch: 1, TokenID: token, TokenType: family,
		Function: core.ESDTSetTokenType, Arguments: [][]byte{token, family}, Target: core.SystemAccountAddress}
	require.NoError(t, source.VerifyAdminEffect(leg), "the control: the store readable")

	fault := errors.New("the store's read fault")
	accounts.fail = fault
	err = source.VerifyAdminEffect(leg)
	require.ErrorIs(t, err, ErrRegistrationBinding)
	require.ErrorIs(t, err, fault, "the store's own error is the cause")
	accounts.fail = nil
	require.NoError(t, source.VerifyAdminEffect(leg), "readable again, admitted again: the source keeps no verdict")

	// A system account that is not a native user account: refused.
	accounts.notNative = true
	require.ErrorIs(t, source.VerifyAdminEffect(leg), ErrRegistrationBinding)
	accounts.notNative = false
	require.NoError(t, source.VerifyAdminEffect(leg))

	// A source whose record bound cannot frame the token's identifier is
	// refused, at construction or at the first read that frames it. NOT
	// reached by this or any test: the source's OWN frame of the identifier
	// (registrationBindingSource.go, after the lifecycle read) - the
	// lifecycle read frames the same identifier with the same codec just
	// before and fails first.
	tiny, err := NewRegistrationBindingSource(s.store, &marshal.GogoProtoMarshalizer{}, s.f.reader.accounts.args.Hasher, 1)
	if err == nil {
		require.ErrorIs(t, tiny.VerifyAdminEffect(leg), ErrRegistrationBinding)
	} else {
		require.ErrorIs(t, err, ErrRegistrationBinding)
	}
}
