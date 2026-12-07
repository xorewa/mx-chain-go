package drwa

import (
	"bytes"
	"encoding/binary"
	"testing"

	"github.com/stretchr/testify/require"
)

// SP2-78, owner entry 50 on entry 18 D-3 (Part A L1234: certificates bind
// "validity and nonce"): the nonce of a scoped authority certificate is the
// value the operation's owning state gives. The consumer puts it into the
// request, the owner's view must state the same value, and every certificate
// carries it in its body. A class has a nonce only by an entry in
// scopedNonceSources; this test preserves the exact Owner181 CDA/FCA
// predecessor source and enters an unrelated withdrawal class for its duration
// with a test-only source.
func TestQualSP278ScopedCertificateCarriesTheOwnersNonce(t *testing.T) {
	require.Equal(t, map[scopedAuthorityUse]string{scopedDecisionWriter: "native committed holder predecessor version"}, scopedNonceSources,
		"only Owner181 H12's approved holder source changes the certificate bytes")
	w := qualSP231New(t, 20, true)
	verify := func(request, viewed scopedAuthorityRequest, proofs ...scopedAuthorityProof) error {
		w.auth.r = viewed
		w.auth.bindRequest()
		context, err := w.f.hook.EvaluatedHeaderTimeContext()
		require.NoError(t, err)
		w.auth.s.v.time = context
		return verifyScopedAuthorityAt(context, w.auth.codec, w.auth.s, request, proofs, w.auth.limits)
	}
	plain := w.request(w.d)
	nonced := plain.clone()
	nonced.nonce = []byte{0, 0, 0, 0, 0, 0, 0, 7}
	other := plain.clone()
	other.nonce = []byte{0, 0, 0, 0, 0, 0, 0, 8}
	sign := func(r scopedAuthorityRequest) scopedAuthorityProof {
		return w.certificate(r, scopedIPAA, "withdrawal", 1, 20)
	}

	// Without a source: the class runs without a nonce, and a nonce nobody
	// approved is refused even when view and certificate agree on it.
	require.NoError(t, verify(plain, plain, sign(plain)))
	require.ErrorIs(t, verify(nonced, nonced, sign(nonced)), errInvalidAuthoritySignatures)

	scopedNonceSources[scopedAdmissionWithdrawal] = "test source"
	defer delete(scopedNonceSources, scopedAdmissionWithdrawal)
	// With a source: the nonce is mandatory, and request, view and certificate
	// must name the same one.
	require.NoError(t, verify(nonced, nonced, sign(nonced)))
	require.ErrorIs(t, verify(plain, plain, sign(plain)), errInvalidAuthoritySignatures, "the class never runs without its nonce")
	require.ErrorIs(t, verify(nonced, other, sign(nonced)), errInvalidAuthoritySignatures, "the owner's view states another nonce")
	require.ErrorIs(t, verify(nonced, plain, sign(nonced)), errInvalidAuthoritySignatures, "the owner's view states none")
	require.Error(t, verify(nonced, nonced, sign(other)), "a certificate signed for another nonce")
	require.Error(t, verify(nonced, nonced, sign(plain)), "a certificate signed without the nonce")
	require.Error(t, verify(other, other, sign(nonced)), "a certificate of an earlier nonce is not reusable at the next")

	// The certificate body: the nonce is its last field, and nothing else differs.
	set := w.auth.s.v.current[scopedIPAA]
	proof := sign(nonced)
	with, err := scopedAuthorityCertificate(w.auth.codec, nonced, proof, set)
	require.NoError(t, err)
	without, err := scopedAuthorityCertificate(w.auth.codec, plain, proof, set)
	require.NoError(t, err)
	a, err := decodeCertificateBody(w.auth.codec, with)
	require.NoError(t, err)
	b, err := decodeCertificateBody(w.auth.codec, without)
	require.NoError(t, err)
	require.Equal(t, nonced.nonce, a.nonce)
	require.Empty(t, b.nonce)
	a.nonce = b.nonce
	require.Equal(t, b, a)
	// The clone is detached.
	cloned := nonced.clone()
	cloned.nonce[7] = 9
	require.True(t, bytes.Equal(nonced.nonce, []byte{0, 0, 0, 0, 0, 0, 0, 7}))
	// The nonce counts against the request's byte limit.
	long := plain.clone()
	long.nonce = make([]byte, w.auth.limits.bytes)
	require.ErrorIs(t, verify(long, long), errInvalidAuthoritySignatures)
}

// Owner decision 64, option B, through a consumer of the certificate body: the
// admission withdrawal (SP2-31). A first admission set of version zero can
// authorize a withdrawal, and so can its successor, which names that set's
// hash and version zero as its predecessor. Certificates signed for the set
// do not serve under another version or another predecessor.
// Owner181 H12's exact scoped class and normal first/successor values.
// This is the existing labelled constitution signer and view, not an
// appointed holder authority or a history/proof fixture for native admission.
func TestQualF1HolderWriterNativeNonceRegistration(t *testing.T) {
	all := qualSP227Rosters(t)
	require.Equal(t, map[scopedAuthorityUse]string{scopedDecisionWriter: "native committed holder predecessor version"}, scopedNonceSources)
	for _, role := range []string{scopedCDA, scopedFCA} {
		for _, predecessor := range []uint64{0, 1} {
			f := qualSP227ConstitutionNew(t, all, all[0].Programme)
			f.r.use, f.r.phase, f.r.purpose = scopedDecisionWriter, scopedDirect, role
			f.r.nonce = binary.BigEndian.AppendUint64(nil, predecessor)
			f.s.v.writer = &scopedWriterContext{subject: bytes.Clone(f.r.subject), digest: bytes.Clone(f.r.digest), ceb: []byte("current CEB"), currentCEB: []byte("current CEB")}
			f.bindRequest()
			proofs := f.sign(t, []scopedAuthorityRequirement{qualSP227Want(role, "writer", scopedCurrent)})
			require.NoError(t, f.verify(proofs))
			encoded, err := scopedAuthorityCertificate(f.codec, f.r, proofs[0], f.s.v.current[role])
			require.NoError(t, err)
			decoded, err := decodeCertificateBody(f.codec, encoded)
			require.NoError(t, err)
			require.Len(t, decoded.nonce, 8)
			require.Equal(t, predecessor, binary.BigEndian.Uint64(decoded.nonce))
			// The normal certificate is not usable if its native owning
			// predecessor observation is temporarily unavailable.
			f.r.nonce = nil
			f.bindRequest()
			require.ErrorIs(t, f.verify(proofs), errInvalidAuthoritySignatures)
		}
	}
}

func TestQualSP278WithdrawalUnderAFirstSetOfVersionZeroAndItsSuccessor(t *testing.T) {
	for name, arrange := range map[string]func(set scopedAuthoritySet) scopedAuthoritySet{
		"a first set of version zero": func(set scopedAuthoritySet) scopedAuthoritySet {
			set.version, set.predecessor, set.predecessorVersion = 0, nil, 0
			return set
		},
		"the successor of a set of version zero": func(set scopedAuthoritySet) scopedAuthoritySet {
			set.version, set.predecessor, set.predecessorVersion = 1, bytes.Repeat([]byte{0x5a}, len(set.hash)), 0
			return set
		},
	} {
		w := qualSP231New(t, 20, true)
		set := arrange(w.auth.s.v.current[scopedIPAA])
		// install makes a set the role's set in the owner's view (the fixture's
		// own signer looks the set up in every reference of the view).
		install := func(s scopedAuthoritySet) { w.auth.s.v.current[scopedIPAA], w.auth.s.v.bound[scopedIPAA] = s, s }
		install(set)
		certificate := w.certificate(w.request(w.d), scopedIPAA, "withdrawal", 1, 20)
		require.Equal(t, set.version, certificate.version, name)

		// Under another version, or another predecessor version, the same
		// certificate is refused and nothing is withdrawn.
		moved := set
		moved.version += 2
		install(moved)
		_, err := w.withdraw(w.d, certificate)
		require.Error(t, err, "%s: presented under another version", name)
		if len(set.predecessor) != 0 {
			other := set
			other.version, other.predecessorVersion = 5, 3
			install(other)
			stale := certificate
			stale.version = other.version
			_, err = w.withdraw(w.d, stale)
			require.Error(t, err, "%s: signed for another predecessor version", name)
		}
		require.Equal(t, admissionDecisionAdmitted, w.status(w.d), name)

		install(set)
		outcome, err := w.withdraw(w.d, certificate)
		require.NoError(t, err, name)
		require.Equal(t, admissionWithdrawalEffective, outcome, name)
	}
}
