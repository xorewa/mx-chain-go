package drwa

import (
	"testing"

	"github.com/multiversx/mx-chain-core-go/hashing/blake2b"
	"github.com/multiversx/mx-chain-core-go/marshal"
	"github.com/stretchr/testify/require"
)

// SP2-38: the creation's read-only check is bound to the header time of the
// call that asked for it. With an admission that carries all eight proofs
// (so the proof-count guard does not answer first), a context that is not
// the source's own — a copy of it — is refused as inactive, and once no
// header is in evaluation the source's own error is returned. Neither can be
// produced by a transaction: the ingress passes the lease's own context
// under the lease's lock.
func TestQualSP238CreationCheckIsBoundToTheCallsHeaderTime(t *testing.T) {
	r := sp238RegistrationNew(t, 1000, nil)
	ingress := r.install()
	headers := r.w.candidate.native.headers
	context, err := headers.EvaluatedHeaderTimeContext()
	require.NoError(t, err)
	manager := ReservedManagerAddress()
	admissions, _, err := ingress.recordsOver(r.w.candidate.writer, headers, []byte(sp238Domain))
	require.NoError(t, err)
	stored, err := admissions.codec.intent(r.ctx.intentID)
	require.NoError(t, err)
	owner, err := r.w.candidate.BindIntent(r.ctx.intentID, stored.digest, manager, &marshal.GogoProtoMarshalizer{}, blake2b.NewBlake2b(), 4096)
	require.NoError(t, err)
	bound, err := owner.WithRegistrationAdmission(headers, []byte(sp238Domain), ingress.args.EnableEpoch, ingress.args.Limits, registrationNoVerifier{},
		registrationStateProofs([]byte("a"), []byte("p"), []byte("i")))
	require.NoError(t, err)
	require.Len(t, bound.proofs, 8)

	// The call's own context reaches the proofs: the verifier that refuses
	// every purpose answers.
	require.ErrorIs(t, bound.checkAuthenticatedCreation(context, r.ctx.intentID, r.creation, manager, []byte("TOKEN")), ErrRegistrationIngress)
	// A copy of the context is not the context in evaluation.
	copied := *context
	require.ErrorIs(t, bound.checkAuthenticatedCreation(&copied, r.ctx.intentID, r.creation, manager, []byte("TOKEN")), ErrInactiveHeaderTime)
	// An admission that does not carry the eight proofs of a creation (the
	// intent's and the token services' admissions carry three) has no
	// creation to check.
	three := *bound
	three.proofs = bound.proofs[:3]
	require.ErrorIs(t, three.checkAuthenticatedCreation(context, r.ctx.intentID, r.creation, manager, []byte("TOKEN")), errInvalidRegistrationRecord)
	// No header in evaluation.
	r.w.end()
	require.Error(t, bound.checkAuthenticatedCreation(context, r.ctx.intentID, r.creation, manager, []byte("TOKEN")))
}
