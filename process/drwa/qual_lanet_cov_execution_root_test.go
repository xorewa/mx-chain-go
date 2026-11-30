package drwa

import (
	"bytes"
	"testing"

	vmcommon "github.com/multiversx/mx-chain-vm-common-go"
	"github.com/stretchr/testify/require"

	"github.com/multiversx/mx-chain-go/state"
)

// Lane T coverage (Contract §6): ResultAccountReader.executionRoot's decode
// refusal, resultAccountReader.go L219–222.
//
// Expected behaviour, fixed first from the function's contract (L216–218 and
// decodeExecution L229–244): the account root is taken only from the producing
// shard's two native V3 headers as decoded from the witness. If either the
// carrying header or the executed header does not decode, there is no root:
// ErrInvalidAccountWitness and a nil root, with no fallback to the other header.
func TestQualLanetCovExecutionRootRefusesAnUndecodableWitness(t *testing.T) {
	f := newQualNativeCarrierFixture(t)
	root, err := f.reader.accounts.executionRoot(f.producer, f.w.Account)
	require.NoError(t, err, "control: the fixture's witness yields its root")
	require.NotEmpty(t, root)

	for _, which := range []string{"carrying header", "executed header"} {
		t.Run(which, func(t *testing.T) {
			w := f.w.Account
			undecodable := bytes.Repeat([]byte{0xff}, 16)
			if which == "carrying header" {
				w.Header = undecodable
			} else {
				w.ExecutedHeader = undecodable
			}
			got, err := f.reader.accounts.executionRoot(f.producer, w)
			require.ErrorIs(t, err, ErrInvalidAccountWitness)
			require.Nil(t, got)
		})
	}
}

// lanetCovShortHasher breaks its own size contract: it states 32 bytes and
// computes one.
type lanetCovShortHasher struct{}

func (lanetCovShortHasher) Compute(string) []byte { return []byte{1} }
func (lanetCovShortHasher) Size() int             { return 32 }
func (lanetCovShortHasher) IsInterfaceNil() bool  { return false }

// Lane T coverage (Contract §6), taken with Lane E's agreement:
// RegistrationAdmission.registerTokenForAuthenticatedCreationOwned's creation
// guard refusal, registrationAdmission.go L249–251 on 11a2f259ab.
//
// Expected behaviour, fixed first: the creation guard binds only a body digest
// of exactly the records hasher's stated size (bindCreationGuard L267–270). If
// the digest the entry computes is not of that size, the registration is
// refused with errInvalidRegistrationRecord before anything is created or
// written: no create call, the same root, an empty journal.
func TestQualLanetCovOwnedRegistrationRefusesADigestOfTheWrongSize(t *testing.T) {
	f := qualRegistrationAdmission(t, "FungibleESDT")
	defer f.end()
	header, err := f.hook.EvaluatedHeaderTimeContext()
	require.NoError(t, err)
	created := 0
	create := func(state.AccountsAdapter, []byte, []byte, []byte, []byte, []byte, uint32, [][]byte) ([]byte, *vmcommon.VMOutput, error) {
		created++
		return nil, nil, nil
	}
	root, err := f.store.RootHash()
	require.NoError(t, err)
	f.admit.owner.records.hasher = lanetCovShortHasher{}
	require.NoError(t, f.boundary.executeOwned(func(op *rollbackOperation) ([]*vmcommon.VMOutput, error) {
		output, e := f.admit.registerTokenForAuthenticatedCreationOwned(op, header, f.owner.id, f.v.body,
			f.body.issuer, f.owner.manager, f.body.requestedTokenFamily, f.v.profile, f.v.name, f.v.ticker, 6, create)
		require.Nil(t, output)
		require.ErrorIs(t, e, errInvalidRegistrationRecord)
		return nil, nil
	}))
	require.Zero(t, created, "nothing was created")
	after, err := f.store.RootHash()
	require.NoError(t, err)
	require.Equal(t, root, after)
	require.Zero(t, f.store.JournalLen())
}
