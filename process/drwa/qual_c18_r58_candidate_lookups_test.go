package drwa

import (
	"bytes"
	"errors"
	"testing"

	"github.com/multiversx/mx-chain-go/state"
	"github.com/multiversx/mx-chain-go/vm"
	vmcommon "github.com/multiversx/mx-chain-vm-common-go"
	"github.com/stretchr/testify/require"
)

// c18OtherAccounts is a second native store: never the candidate's own.
func c18OtherAccounts(t *testing.T) state.AccountsAdapter {
	t.Helper()
	return qualRegistrationStore(t, 0)
}

// c18RequireBusy is the classifier's direct "cannot take the read
// dependency" result: block-failing, never a public refusal.
func c18RequireBusy(t *testing.T, err error) {
	t.Helper()
	require.True(t, vm.IsDirectDRWAClassificationUnavailable(err))
	require.ErrorIs(t, err, ErrExecutionBusy)
	require.Equal(t, vm.DRWANodeLocal, vm.ClassOfDRWAError(err))
}

// The candidate's read guards of the native registration association: a
// foreign or absent context, a busy or replaced projection and a failed
// containment owner never become "not registered".
func TestC18R58NativeRegistrationLookupGuards(t *testing.T) {
	j := sp238JoinedOf(t, &sp238Joined{byDrivers: true})
	r := j.e.r.w.candidate
	accounts := r.writer.state.accounts
	registered, err := r.HasDRWANativeRegistration(accounts, j.e.token)
	require.NoError(t, err)
	require.True(t, registered, "the fixture's atomic registration is present")

	var absent *registrationCandidate
	registered, err = absent.HasDRWANativeRegistration(accounts, j.e.token)
	require.Same(t, errInvalidMetaContext, err)
	require.False(t, registered)
	registered, err = r.HasDRWANativeRegistration(c18OtherAccounts(t), j.e.token)
	require.Same(t, errInvalidMetaContext, err)
	require.False(t, registered)

	// A non-token operand is ordinary before any read: even a present
	// (corrupt) association under that key is not consulted.
	operand := []byte("not a token identifier")
	account, err := r.writer.state.systemAccount()
	require.NoError(t, err)
	require.NoError(t, account.SaveKeyValue(append([]byte(registrationAssociationPrefix), operand...), []byte("corrupt")))
	require.NoError(t, accounts.SaveAccount(account))
	registered, err = r.HasDRWANativeRegistration(accounts, operand)
	require.NoError(t, err)
	require.False(t, registered)

	r.view.parent.mut.Lock()
	registered, err = r.HasDRWANativeRegistration(accounts, j.e.token)
	r.view.parent.mut.Unlock()
	c18RequireBusy(t, err)
	require.False(t, registered)

	active := r.view.parent.active
	r.view.parent.active = nil
	registered, err = r.HasDRWANativeRegistration(accounts, j.e.token)
	r.view.parent.active = active
	require.Same(t, errInvalidMetaContext, err)
	require.False(t, registered)

	failure := vm.DRWALocalRecordFault("c18 containment failure", errors.New("synthetic retained failure"))
	owner := r.view.material.owner
	owner.failure = failure
	registered, err = r.HasDRWANativeRegistration(accounts, j.e.token)
	owner.failure = nil
	require.Same(t, failure, err, "the owner's retained failure is returned as is")
	require.Equal(t, vm.DRWANodeLocal, vm.ClassOfDRWAError(err))
	require.False(t, registered)

	// A node without the registration ingress admits no native association.
	ingress := r.ingress
	r.ingress = nil
	registered, err = r.HasDRWANativeRegistration(accounts, j.e.token)
	r.ingress = ingress
	require.NoError(t, err)
	require.False(t, registered)

	registered, err = r.HasDRWANativeRegistration(accounts, j.e.token)
	require.NoError(t, err)
	require.True(t, registered, "every guard above restored")
}

// The same guards of the admin-effect token selector, and a committed effect
// whose canonical record carries a non-token identifier.
func TestC18R58OpenEffectTokenGuards(t *testing.T) {
	j := sp238JoinedOf(t, &sp238Joined{byDrivers: true})
	r, chain := j.e.r.w.candidate, j.chain
	accounts := r.writer.state.accounts
	id, _, err := chain.effects.Open(&vmcommon.VMOutput{}, chain.limited(), 1<<20)
	require.NoError(t, err)

	r.drivers = nil
	token, found, err := r.DRWAOpenEffectToken(accounts, id)
	require.NoError(t, err, "a node without the registration drivers selects nothing")
	require.False(t, found)
	require.Empty(t, token)
	r.drivers = chain.drivers

	var absent *registrationCandidate
	_, found, err = absent.DRWAOpenEffectToken(accounts, id)
	require.Same(t, errInvalidMetaContext, err)
	require.False(t, found)
	_, found, err = r.DRWAOpenEffectToken(c18OtherAccounts(t), id)
	require.Same(t, errInvalidMetaContext, err)
	require.False(t, found)

	effects := r.drivers.args.Effects
	codec := effects.codec
	effects.codec = nil
	_, found, err = r.DRWAOpenEffectToken(accounts, id)
	effects.codec = codec
	require.Same(t, errInvalidMetaContext, err)
	require.False(t, found)

	r.view.parent.mut.Lock()
	_, found, err = r.DRWAOpenEffectToken(accounts, id)
	r.view.parent.mut.Unlock()
	c18RequireBusy(t, err)
	require.False(t, found)

	active := r.view.parent.active
	r.view.parent.active = nil
	_, found, err = r.DRWAOpenEffectToken(accounts, id)
	r.view.parent.active = active
	require.Same(t, errInvalidMetaContext, err)
	require.False(t, found)

	owner := r.view.material.owner
	owner.closed = true
	_, found, err = r.DRWAOpenEffectToken(accounts, id)
	owner.closed = false
	require.Same(t, ErrExecutionClosed, err)
	require.False(t, found)

	token, found, err = r.DRWAOpenEffectToken(accounts, id)
	require.NoError(t, err)
	require.True(t, found)
	require.Equal(t, j.e.token, token, "every guard above restored")

	// The committed record is re-encoded canonically with a token
	// identifier that is no token: it decodes, and is refused.
	account, open, policy, err := effects.load(id)
	require.NoError(t, err)
	require.NotNil(t, open)
	open.TokenID = []byte("no-token")
	raw, err := effects.encode(open, policy)
	require.NoError(t, err)
	require.NoError(t, account.SaveKeyValue(append([]byte(openEffectPrefix), id...), raw))
	require.NoError(t, codec.state.accounts.SaveAccount(account))
	_, decoded, _, err := effects.load(id)
	require.NoError(t, err, "the planted record is canonical")
	require.Equal(t, []byte("no-token"), decoded.TokenID)
	token, found, err = r.DRWAOpenEffectToken(accounts, id)
	require.Same(t, ErrInvalidAdminEffect, err)
	require.Equal(t, vm.DRWADeterministic, vm.ClassOfDRWAError(err))
	require.False(t, found)
	require.Empty(t, token)
}

// The VM's selected-transition admission lookup: only a registered root
// function with a digest-sized, non-token operand reaches the installed
// lookup, which gets its own copy of the operand; its answer and error are
// returned unchanged.
func TestC18R58SelectedTransitionDriverLookup(t *testing.T) {
	j := sp238JoinedOf(t, &sp238Joined{byDrivers: true})
	r := j.e.r.w.candidate
	accounts := r.writer.state.accounts
	transition := bytes.Repeat([]byte{0xa7}, 32)
	require.False(t, vmcommon.ValidateToken(transition))

	var absent *registrationCandidate
	isDriver, selected, err := absent.DRWASelectedTransitionDriver(accounts, RootGasStartFunctionName, transition)
	require.Same(t, errInvalidMetaContext, err)
	require.False(t, isDriver)
	require.False(t, selected)
	isDriver, selected, err = r.DRWASelectedTransitionDriver(c18OtherAccounts(t), RootGasStartFunctionName, transition)
	require.Same(t, errInvalidMetaContext, err)
	require.False(t, isDriver || selected)

	extensions := r.extensions
	r.extensions = nil
	isDriver, selected, err = r.DRWASelectedTransitionDriver(accounts, RootGasStartFunctionName, transition)
	require.NoError(t, err)
	require.False(t, isDriver || selected, "no extension: not a selected driver")

	classification := &MetaClassification{}
	operation := func(*vmcommon.ContractCallInput, uint64) (*vmcommon.VMOutput, uint64, error) { return nil, 0, nil }
	var seen [][]byte
	answer, answerErr := true, error(nil)
	lookup := func(operand []byte) (bool, error) {
		seen = append(seen, operand)
		operand[0] ^= 0xff // the lookup owns its copy
		return answer, answerErr
	}
	require.NoError(t, classification.SetSelectedTransitionDriverOperation(RootGasStartFunctionName, operation, lookup))
	r.extensions = classification.extensions
	defer func() { r.extensions = extensions }()

	isDriver, selected, err = r.DRWASelectedTransitionDriver(accounts, RootGasAdvanceFunctionName, transition)
	require.NoError(t, err)
	require.False(t, isDriver || selected, "an unregistered root function is no selected driver")

	for _, operand := range [][]byte{[]byte("ROOT-abcdef"), transition[:31], append(bytes.Clone(transition), 0)} {
		isDriver, selected, err = r.DRWASelectedTransitionDriver(accounts, RootGasStartFunctionName, operand)
		require.NoError(t, err)
		require.True(t, isDriver)
		require.False(t, selected, "a token-shaped or wrong-size operand keeps the ordinary path")
	}
	require.Empty(t, seen, "the lookup is not consulted for those operands")

	isDriver, selected, err = r.DRWASelectedTransitionDriver(accounts, RootGasStartFunctionName, transition)
	require.NoError(t, err)
	require.True(t, isDriver)
	require.True(t, selected)
	require.Len(t, seen, 1)
	require.Equal(t, bytes.Repeat([]byte{0xa7}, 32), transition, "the caller's operand is not changed by the lookup")

	answer, answerErr = false, vm.DRWAWorkPending(errors.New("synthetic selected source pending"))
	isDriver, selected, err = r.DRWASelectedTransitionDriver(accounts, RootGasStartFunctionName, transition)
	require.True(t, isDriver)
	require.False(t, selected)
	require.Same(t, answerErr, err)
	require.Equal(t, vm.DRWAPending, vm.ClassOfDRWAError(err))
}
