package drwa

import (
	"bytes"
	"testing"

	"github.com/stretchr/testify/require"
)

// The ENROLL mandate of the enrolment operation (model page
// ENROLMENT_INGRESS_MODEL.md, section 5, reviewed by Lane S; owner decisions
// 96 - the authority-role policy A, address-derived, initial synthetic
// qualification only - and 98: "(a) Genesis-committed appointment."): the
// enrolment of a programme's two authority sets is admitted when the
// operation's authenticated caller is the owner address inside the scope.
// The mandate's evidence is that caller as the lease established it, never a
// public argument. The two possession proofs and the genesis-committed
// appointment are the writer's own checks and stay as they are.
func TestQualSP238TheEnrolmentMandateAdmitsTheScopeOwnersOwnCall(t *testing.T) {
	f, g, args, _, bodies, approval := qualInitialPair(t)
	mandate, err := newEnrolmentMandate(f.records, f.d.owner, []byte("program"))
	require.NoError(t, err)
	f.records.mandates = mandate
	writes := qualInitialWrites(t, f)

	require.NoError(t, qualInitialInstall(f, g, args, mandate.evidence(), bodies, approval))
	for _, w := range writes {
		require.Equal(t, w.value, qualRegistryValue(t, f.store, string(w.key)))
	}
	// The exact repeat by the same caller: accepted, nothing written.
	root, err := f.store.RootHash()
	require.NoError(t, err)
	require.NoError(t, qualInitialInstall(f, g, args, mandate.evidence(), bodies, approval))
	after, err := f.store.RootHash()
	require.NoError(t, err)
	require.Equal(t, root, after)
}

func TestQualSP238TheEnrolmentMandateRefusesEveryOtherCall(t *testing.T) {
	other := bytes.Repeat([]byte{9}, 32)
	contract := append(make([]byte, 8), bytes.Repeat([]byte{7}, 24)...)

	// Through the writer: nothing is written by a refused enrolment.
	for name, build := range map[string]func(f *qualScopedFixture) (scopedAdmissionMandates, [][]byte){
		"a caller who is not the scope's owner": func(f *qualScopedFixture) (scopedAdmissionMandates, [][]byte) {
			m, err := newEnrolmentMandate(f.records, other, []byte("program"))
			require.NoError(t, err)
			return m, m.evidence()
		},
		"the owner's call for another programme": func(f *qualScopedFixture) (scopedAdmissionMandates, [][]byte) {
			m, err := newEnrolmentMandate(f.records, f.d.owner, []byte("another programme"))
			require.NoError(t, err)
			return m, m.evidence()
		},
		"evidence that is not the authenticated caller": func(f *qualScopedFixture) (scopedAdmissionMandates, [][]byte) {
			m, err := newEnrolmentMandate(f.records, f.d.owner, []byte("program"))
			require.NoError(t, err)
			return m, [][]byte{bytes.Clone(other), bytes.Clone(other)}
		},
		"evidence right for one set and wrong for the other": func(f *qualScopedFixture) (scopedAdmissionMandates, [][]byte) {
			m, err := newEnrolmentMandate(f.records, f.d.owner, []byte("program"))
			require.NoError(t, err)
			return m, [][]byte{m.evidence()[0], bytes.Clone(other)}
		},
	} {
		f, g, args, _, bodies, approval := qualInitialPair(t)
		mandate, evidence := build(f)
		f.records.mandates = mandate
		root, err := f.store.RootHash()
		require.NoError(t, err)
		require.ErrorIs(t, qualInitialInstall(f, g, args, evidence, bodies, approval), errScopedAdmission, name)
		after, err := f.store.RootHash()
		require.NoError(t, err)
		require.Equal(t, root, after, name)
		for _, w := range qualInitialWrites(t, f) {
			require.Empty(t, qualRegistryValue(t, f.store, string(w.key)), name)
		}
	}

	// The mandate itself.
	f := qualScopedNew(t)
	mandate, err := newEnrolmentMandate(f.records, f.d.owner, []byte("program"))
	require.NoError(t, err)
	evidence, digest := mandate.evidence()[0], []byte("version identity")
	require.NoError(t, mandate.Verify("ENROLL", f.scope, nil, digest, evidence), "the control")
	for _, purpose := range []string{"ADMISSION", "WITHDRAW", "SUCCESSOR", "enroll", ""} {
		require.ErrorIs(t, mandate.Verify(purpose, f.scope, nil, digest, evidence), errScopedAdmission, "purpose %q", purpose)
	}
	require.ErrorIs(t, mandate.Verify("ENROLL", f.scope, []byte("a predecessor"), digest, evidence), errScopedAdmission, "an enrolment has no predecessor")
	require.ErrorIs(t, mandate.Verify("ENROLL", f.scope, nil, nil, evidence), errScopedAdmission, "no version identity")
	require.ErrorIs(t, mandate.Verify("ENROLL", append(bytes.Clone(f.scope), 0), nil, digest, evidence), errScopedAdmission, "another scope")
	require.ErrorIs(t, mandate.Verify("ENROLL", f.scope, nil, digest, nil), errScopedAdmission, "no evidence")
	require.ErrorIs(t, (*enrolmentMandate)(nil).Verify("ENROLL", f.scope, nil, digest, evidence), errScopedAdmission)
	require.True(t, (*enrolmentMandate)(nil).IsInterfaceNil())
	require.False(t, mandate.IsInterfaceNil())
	// The evidence is a copy: changing it does not change the mandate.
	evidence[0] ^= 0xff
	require.NoError(t, mandate.Verify("ENROLL", f.scope, nil, digest, mandate.evidence()[1]))

	// Construction.
	_, err = newEnrolmentMandate(nil, f.d.owner, []byte("program"))
	require.ErrorIs(t, err, errScopedAdmission)
	_, err = newEnrolmentMandate(f.records, contract, []byte("program"))
	require.ErrorIs(t, err, errInitialQualificationCaller, "a contract address (owner decision 79, answer 4)")
	_, err = newEnrolmentMandate(f.records, f.d.owner[:31], []byte("program"))
	require.ErrorIs(t, err, errScopedAdmission)
	_, err = newEnrolmentMandate(f.records, f.d.owner, nil)
	require.ErrorIs(t, err, errScopedAdmission)
}
