package drwa

import (
	"testing"

	"github.com/multiversx/mx-chain-core-go/core"
	vmcommon "github.com/multiversx/mx-chain-vm-common-go"
	"github.com/stretchr/testify/require"

	"github.com/multiversx/mx-chain-go/state"
)

// The original registration owner must not publish a nil native result.
// The underlying registration writer rejects that outcome before retaining
// any member, intent consumption or count. A subsequent lawful registration
// still succeeds, and a second use of the successful call owner is refused.
func TestQualF5RegistrationCallOwnerRetainsOnlyCompleteNativeResult(t *testing.T) {
	f := qualRegistrationAdmission(t, core.FungibleESDT)
	t.Cleanup(f.end)
	context, err := f.hook.EvaluatedHeaderTimeContext()
	require.NoError(t, err)
	token := []byte("TOKEN-abcdef")
	intentKey := append([]byte(registrationIntentPrefix), f.owner.id...)
	intent := qualActivationValue(t, f.store, intentKey)
	root, err := f.store.RootHash()
	require.NoError(t, err)
	journal := f.store.JournalLen()
	var owned *registrationCallOwner
	run := func(create func(state.AccountsAdapter) ([]byte, *vmcommon.VMOutput, error)) error {
		return f.boundary.executeOwned(func(op *rollbackOperation) ([]*vmcommon.VMOutput, error) {
			owned = &registrationCallOwner{admission: f.admit, operation: op, context: context}
			err := owned.RegisterTokenForAuthenticatedCreation(f.owner.id, f.v.body, f.body.issuer, f.owner.manager,
				f.body.requestedTokenFamily, f.v.profile, f.v.name, f.v.ticker, 6,
				func(accounts state.AccountsAdapter, _, _, _, _, _ []byte, _ uint32, _ [][]byte) ([]byte, *vmcommon.VMOutput, error) {
					return create(accounts)
				})
			if err != nil {
				return nil, err
			}
			return []*vmcommon.VMOutput{owned.DRWARegistrationOutput()}, nil
		})
	}
	calls := 0
	err = run(func(state.AccountsAdapter) ([]byte, *vmcommon.VMOutput, error) {
		calls++
		return token, nil, nil
	})
	require.ErrorIs(t, err, ErrInvalidRegistryRegistration)
	require.Equal(t, 1, calls)
	require.Nil(t, owned.DRWARegistrationOutput())
	after, err := f.store.RootHash()
	require.NoError(t, err)
	require.Equal(t, root, after)
	require.Equal(t, journal, f.store.JournalLen())
	require.Equal(t, intent, qualActivationValue(t, f.store, intentKey))
	require.Empty(t, qualActivationValue(t, f.store, append([]byte(registryMemberKeyPrefix), token...)))

	require.NoError(t, run(qualRegistrationCreator(t, string(token))))
	out := owned.DRWARegistrationOutput()
	require.NotNil(t, out)
	require.Equal(t, vmcommon.Ok, out.ReturnCode)
	require.Equal(t, qualRecordFrame(f.verify.body, []byte("CONSUMED"), token), qualActivationValue(t, f.store, intentKey))
	require.Equal(t, []byte{1}, qualActivationValue(t, f.store, append([]byte(registryMemberKeyPrefix), token...)))
	require.Equal(t, qualA38U64(1), qualActivationValue(t, f.store, []byte(registryCountKey)))
	beforeDuplicate, err := f.store.RootHash()
	require.NoError(t, err)
	journal = f.store.JournalLen()
	require.ErrorIs(t, owned.RegisterTokenForAuthenticatedCreation(nil, nil, nil, nil, nil, nil, nil, nil, 0, nil), ErrRegistrationIngress)
	require.Same(t, out, owned.DRWARegistrationOutput())
	after, err = f.store.RootHash()
	require.NoError(t, err)
	require.Equal(t, beforeDuplicate, after)
	require.Equal(t, journal, f.store.JournalLen())
}

// With the constructor's dependencies missing, the verifier does not exist;
// construction over a valid store binds exactly one non-nil codec to both
// the verifier and its CEB decoder and leaves the account state untouched.
func TestQualF5SetupAdminStateConstructorIsReadOnlyAndBindsDecoder(t *testing.T) {
	w := sp238AdminWorldNew(t, nil)
	base := w.verifier.args
	root, err := w.store.RootHash()
	require.NoError(t, err)
	journal := w.store.JournalLen()
	bad := base
	bad.RecordBytes = 0
	verifier, err := NewSetupAdminState(bad)
	require.Nil(t, verifier)
	require.ErrorIs(t, err, ErrSetupAdminState)
	require.ErrorIs(t, err, errInvalidRegistrationRecord)
	verifier, err = NewSetupAdminState(base)
	require.NoError(t, err)
	require.NotNil(t, verifier.codec)
	require.Same(t, verifier.codec, verifier.ceb.codec)
	require.Same(t, w.store, verifier.codec.state.accounts)
	after, err := w.store.RootHash()
	require.NoError(t, err)
	require.Equal(t, root, after)
	require.Equal(t, journal, w.store.JournalLen())
}
