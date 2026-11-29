package drwa

import (
	"bytes"
	"testing"

	"github.com/stretchr/testify/require"
)

// Asked by the mutation self-audit (block 1, M2; registrationVerifier.go L106
// and L125, registrationIntentIngress.go L38): each compares a value it
// computes with a value the CALLER supplies, after `err != nil ||`. If the
// computation fails it yields nothing, and nothing equals an empty supplied
// value - so the error operand alone stands between a failed computation and
// a passed comparison. Here each computation is made to fail and the caller
// supplies nothing: the verifier must refuse.
//
// The computations can fail on reachable input: an intent body that frames
// within the record bound but whose identity preimage does not (bodies of
// 4,060 bytes and more, TestQualSP238AnIntentBodyNearTheRecordBound), and a
// creation request above the record bound.
func TestQualSP238AFailedComputationNeverEqualsAnEmptySuppliedValue(t *testing.T) {
	r := sp238RegistrationNew(t, 1000, nil)
	ingress := r.install()
	headers := r.w.candidate.native.headers
	admissions, approvals, err := ingress.recordsOver(r.w.candidate.writer, headers, []byte(sp238Domain))
	require.NoError(t, err)
	context, err := headers.EvaluatedHeaderTimeContext()
	require.NoError(t, err)
	at, epoch, err := scopedAdmissionTime(context)
	require.NoError(t, err)
	roles := registrationRoles{ingress.args.AdmissionRole, ingress.args.IndependentRole}
	supports := func([]byte) bool { return true }
	capacity := func() (uint64, uint64, error) { return 0, 8, nil }
	build := func(creation []byte) *registrationCallVerifier {
		v, buildErr := newRegistrationCallVerifier(approvals, admissions, headers, roles,
			registrationCall{caller: bytes.Clone(r.ctx.issuer), creation: creation, manager: ReservedManagerAddress(), profile: []byte("profile")},
			supports, capacity)
		require.NoError(t, buildErr)
		return v
	}
	issuer := []byte(registrationPurposeIssuer)

	// The body whose identity cannot be computed.
	fields := qualA38Split(r.ctx.intentBody)
	fields[3] = append(bytes.Clone(fields[3]), bytes.Repeat([]byte{'n'}, 4090-len(sp238LongFrame(fields...)))...)
	large := sp238LongFrame(fields...)
	decoded, err := admissions.codec.decodeBody(large)
	require.NoError(t, err, "premise: the body is a readable intent body")
	_, _, _, err = admissions.codec.identity(decoded)
	require.Error(t, err, "premise: its identity cannot be computed")
	require.Equal(t, r.ctx.issuer, decoded.issuer)

	// The call verifier. Control: the issuer purpose for the world's intent.
	v := build(r.creation)
	require.NoError(t, v.VerifyRegistration(registrationPurposeIssuer, r.ctx.intentID, r.ctx.intentHash, r.ctx.intentBody, qualA38Hash(r.creation), issuer, at, epoch))
	// L125: no identity, and the caller supplies no hash and no identifier.
	for _, empty := range [][]byte{nil, {}} {
		require.True(t, v.VerifyRegistration(registrationPurposeIssuer, empty, empty, large, qualA38Hash(r.creation), issuer, at, epoch) ==
			errInvalidRegistrationRecord, "an intent without an identity, with nothing supplied for it")
	}
	// L106: a creation request above the record bound has no digest, and the
	// caller supplies none.
	oversize := build(bytes.Repeat([]byte{'c'}, 4097))
	_, err = approvals.hash(bytes.Repeat([]byte{'c'}, 4097))
	require.Error(t, err, "premise: the creation request has no digest")
	for _, empty := range [][]byte{nil, {}} {
		require.True(t, oversize.VerifyRegistration(registrationPurposeIssuer, r.ctx.intentID, r.ctx.intentHash, r.ctx.intentBody, empty, issuer, at, epoch) ==
			errInvalidRegistrationRecord, "a creation request without a digest, with none supplied")
	}

	// The intent verifier, L38. Control, then the same failed identity.
	intents := &registrationIntentVerifier{records: admissions.codec, caller: bytes.Clone(r.ctx.issuer)}
	require.NoError(t, intents.VerifyRegistration(bootstrapAuthorityPurpose, r.ctx.intentID, r.ctx.intentHash, r.ctx.intentBody, nil, []byte("proof"), at, epoch))
	for _, empty := range [][]byte{nil, {}} {
		require.True(t, intents.VerifyRegistration(bootstrapAuthorityPurpose, empty, empty, large, nil, []byte("proof"), at, epoch) ==
			errInvalidRegistrationRecord, "the intent verifier: no identity, nothing supplied")
	}
}
