package drwa

import (
	"bytes"
	"testing"

	"github.com/multiversx/mx-chain-core-go/core"
	vmcommon "github.com/multiversx/mx-chain-vm-common-go"
	"github.com/stretchr/testify/require"

	"github.com/multiversx/mx-chain-go/state"
)

// The two entries that borrow the original native operation refuse a request
// that names no operation, no header, another intent or no creation body, and
// a cancellation of another token, before anything is created or written.
func TestQualClosingOwnedRegistrationEntryRefusesWrongRequests(t *testing.T) {
	f := qualRegistrationAdmission(t, core.FungibleESDT)
	defer f.end()
	header, err := f.hook.EvaluatedHeaderTimeContext()
	require.NoError(t, err)
	created := 0
	create := func(state.AccountsAdapter, []byte, []byte, []byte, []byte, []byte, uint32, [][]byte) ([]byte, *vmcommon.VMOutput, error) {
		created++
		return nil, nil, nil
	}
	register := func(op *rollbackOperation, context *HeaderTimeContext, intent, body []byte) error {
		output, e := f.admit.registerTokenForAuthenticatedCreationOwned(op, context, intent, body,
			f.body.issuer, f.owner.manager, f.body.requestedTokenFamily, f.v.profile, f.v.name, f.v.ticker, 6, create)
		require.Nil(t, output)
		return e
	}
	root, err := f.store.RootHash()
	require.NoError(t, err)
	require.ErrorIs(t, register(nil, header, f.owner.id, f.v.body), errInvalidMetaContext, "no operation")
	require.NoError(t, f.boundary.executeOwned(func(op *rollbackOperation) ([]*vmcommon.VMOutput, error) {
		require.ErrorIs(t, register(op, nil, f.owner.id, f.v.body), errInvalidMetaContext, "no header")
		require.ErrorIs(t, register(op, header, []byte("another intent"), f.v.body), errInvalidRegistrationRecord)
		require.ErrorIs(t, register(op, header, f.owner.id, nil), errInvalidRegistrationRecord, "no creation body")
		require.ErrorIs(t, register(op, header, f.owner.id, bytes.Repeat([]byte{1}, f.owner.records.maxBytes+1)), errInvalidRegistrationRecord,
			"a creation body over the record bound")
		return nil, nil
	}))
	require.Zero(t, created, "nothing was created")
	after, err := f.store.RootHash()
	require.NoError(t, err)
	require.Equal(t, root, after)
	require.Zero(t, f.store.JournalLen())
}

func TestQualClosingOwnedCancellationEntryRefusesWrongRequests(t *testing.T) {
	x := qualT46New(t, core.FungibleESDT)
	defer x.f.end()
	header, err := x.f.hook.EvaluatedHeaderTimeContext()
	require.NoError(t, err)
	proofs := 0
	native := func(state.AccountsAdapter, []byte, []byte, []byte) ([]byte, error) {
		proofs++
		return nil, nil
	}
	owner := any(x.c).(*RegistrationCancellation)
	root, err := x.f.store.RootHash()
	require.NoError(t, err)
	require.ErrorIs(t, (*RegistrationCancellation)(nil).cancelBootstrapRegistrationOwned(nil, header, x.token, x.f.owner.id, x.pa, x.co, x.state, native),
		errInvalidRegistrationRecord)
	require.ErrorIs(t, (&RegistrationCancellation{}).cancelBootstrapRegistrationOwned(nil, header, x.token, x.f.owner.id, x.pa, x.co, x.state, native),
		errInvalidRegistrationRecord, "a cancellation without its owner")
	err = x.f.boundary.executeOwned(func(operation *rollbackOperation) ([]*vmcommon.VMOutput, error) {
		return nil, owner.cancelBootstrapRegistrationOwned(operation, header, []byte("OTHER-abcdef"), x.f.owner.id, x.pa, x.co, x.state, native)
	})
	require.Error(t, err, "a token that is not the registered one")
	require.Zero(t, proofs, "the native proof is not asked for another token")
	// A request that is malformed before any proof is read.
	for label, request := range map[string]func(operation *rollbackOperation) error{
		"a name that is no token identifier": func(operation *rollbackOperation) error {
			return owner.cancelBootstrapRegistrationOwned(operation, header, []byte("x"), x.f.owner.id, x.pa, x.co, x.state, native)
		},
		"another intent": func(operation *rollbackOperation) error {
			return owner.cancelBootstrapRegistrationOwned(operation, header, x.token, []byte("another intent"), x.pa, x.co, x.state, native)
		},
		"no native proof function": func(operation *rollbackOperation) error {
			return owner.cancelBootstrapRegistrationOwned(operation, header, x.token, x.f.owner.id, x.pa, x.co, x.state, nil)
		},
		"no Program Administration proof": func(operation *rollbackOperation) error {
			return owner.cancelBootstrapRegistrationOwned(operation, header, x.token, x.f.owner.id, nil, x.co, x.state, native)
		},
		"a state proof over the record bound": func(operation *rollbackOperation) error {
			return owner.cancelBootstrapRegistrationOwned(operation, header, x.token, x.f.owner.id, x.pa, x.co,
				bytes.Repeat([]byte{1}, x.f.owner.records.maxBytes), native)
		},
	} {
		err = x.f.boundary.executeOwned(func(operation *rollbackOperation) ([]*vmcommon.VMOutput, error) { return nil, request(operation) })
		require.ErrorIs(t, err, errInvalidRegistrationRecord, label)
	}
	require.Zero(t, proofs)
	after, err := x.f.store.RootHash()
	require.NoError(t, err)
	require.Equal(t, root, after)
}
