package drwa

import (
	"encoding/binary"
	"testing"

	"github.com/stretchr/testify/require"
)

// The correction of DEFECTS 41 (owner entry 102, answer 4: "A, with exact
// scoped withdrawal and lawful re-admission."; Claude A's ruling R1 with Lane
// S's construction; model page ENROLMENT_INGRESS_MODEL.md, additions four to
// six). One explicit record per (scope, issuer): created with the value zero
// by the issuer's first admission in the scope, replaced by one by a
// withdrawal, REQUIRED TO EXIST by the admission and by every consumer.
//
// These tests are written BEFORE the product change and fail on a product
// without the record. The key's grammar is fixed here, independently:
// "standing@" and the fixture's own digest of (scope, issuer).

func sp238StandingKey(f *qualScopedFixture, issuer []byte) string {
	return scopedAdmissionPrefix + "standing@" + string(qualScopedHash("STANDING", f.scope, issuer))
}

func sp238Standing(t *testing.T, f *qualScopedFixture, issuer []byte) []byte {
	t.Helper()
	return qualRegistryValue(t, f.store, sp238StandingKey(f, issuer))
}

func sp238Version(f *qualScopedFixture, version string) scopedAdmissionDecision {
	d := f.d
	d.version = []byte(version)
	return d
}

func sp238WithdrawProofOf(f *qualScopedFixture, d scopedAdmissionDecision) []byte {
	id := qualScopedHash("DECISION", f.scope, d.issuer, d.version)
	return f.mandates.proof("WITHDRAW", d.authority, qualScopedHash("WITHDRAW", f.scope, id, sp238DecisionBody(f, d), d.authority))
}

func sp238Tombstone(t *testing.T, f *qualScopedFixture, d scopedAdmissionDecision) []byte {
	t.Helper()
	return qualRegistryValue(t, f.store, scopedAdmissionPrefix+"withdrawn@"+string(qualScopedHash("DECISION", f.scope, d.issuer, d.version)))
}

var sp238InForce, sp238Withdrawn = make([]byte, 8), binary.BigEndian.AppendUint64(nil, 1)

func TestQualSP238TheFirstAdmissionOfAnIssuerCreatesItsStandingRecordAtZero(t *testing.T) {
	f := qualScopedNew(t)
	f.enroll(t)
	require.Empty(t, sp238Standing(t, f, f.d.issuer), "no decision, no standing record")
	f.admit(t)
	require.Equal(t, sp238InForce, sp238Standing(t, f, f.d.issuer))
	require.NoError(t, f.checkDecision(f.context, f.d))

	// A second version of the same issuer: admitted, the record untouched.
	second := sp238Version(f, "decision-2")
	require.NoError(t, f.records.admit(f.context, second, sp238AdmissionProof(f, second)))
	require.Equal(t, sp238InForce, sp238Standing(t, f, f.d.issuer))
	require.NoError(t, f.checkDecision(f.context, second))

	// Another issuer in the same scope has its own record.
	other := f.d
	other.issuer = append([]byte{}, f.d.issuer...)
	other.issuer[0] ^= 0xff
	require.Empty(t, sp238Standing(t, f, other.issuer))
	require.NoError(t, f.records.admit(f.context, other, sp238AdmissionProof(f, other)))
	require.Equal(t, sp238InForce, sp238Standing(t, f, other.issuer))
}

func TestQualSP238AWithdrawalCoversEveryVersionOfTheIssuerInTheScope(t *testing.T) {
	f := qualScopedNew(t)
	f.enroll(t)
	f.admit(t)
	second, third := sp238Version(f, "decision-2"), sp238Version(f, "decision-3")
	require.NoError(t, f.records.admit(f.context, second, sp238AdmissionProof(f, second)))
	// A certificate for a third version, signed BEFORE the withdrawal and
	// never submitted.
	held := sp238AdmissionProof(f, third)
	other := f.d
	other.issuer = append([]byte{}, f.d.issuer...)
	other.issuer[0] ^= 0xff
	require.NoError(t, f.records.admit(f.context, other, sp238AdmissionProof(f, other)))

	require.NoError(t, f.records.withdraw(f.context, f.d, f.withdrawProof()))
	require.Equal(t, sp238Withdrawn, sp238Standing(t, f, f.d.issuer))
	require.Equal(t, f.body(), sp238Tombstone(t, f, f.d), "the named version's own permanent record")

	// The named version, and every other version recorded before.
	require.Error(t, f.checkDecision(f.context, f.d))
	require.Error(t, f.checkDecision(f.context, second), "a version recorded before the withdrawal is out of force")
	require.Empty(t, sp238Tombstone(t, f, second), "without a record of its own")

	// No decision of that issuer in that scope is admitted afterwards (R1):
	// not the held certificate, not one signed after the withdrawal, not a
	// repeat of either recorded version.
	root, err := f.store.RootHash()
	require.NoError(t, err)
	for name, attempt := range map[string]func() error{
		"a certificate held from before the withdrawal": func() error { return f.records.admit(f.context, third, held) },
		"a certificate signed after the withdrawal":     func() error { return f.records.admit(f.context, third, sp238AdmissionProof(f, third)) },
		"a repeat of the withdrawn version":             func() error { return f.records.admit(f.context, f.d, sp238AdmissionProof(f, f.d)) },
		"a repeat of the other recorded version":        func() error { return f.records.admit(f.context, second, sp238AdmissionProof(f, second)) },
	} {
		require.ErrorIs(t, attempt(), errScopedAdmission, name)
		after, rootErr := f.store.RootHash()
		require.NoError(t, rootErr)
		require.Equal(t, root, after, "%s: nothing written", name)
	}

	// Another issuer of the same scope is unaffected.
	require.Equal(t, sp238InForce, sp238Standing(t, f, other.issuer))
	require.NoError(t, f.checkDecision(f.context, other))

	// The explicit withdrawal of the other recorded version is still
	// accepted: its own permanent record, the standing record as it is.
	require.NoError(t, f.records.withdraw(f.context, second, sp238WithdrawProofOf(f, second)))
	require.Equal(t, sp238DecisionBody(f, second), sp238Tombstone(t, f, second))
	require.Equal(t, sp238Withdrawn, sp238Standing(t, f, f.d.issuer))

	// A repeated withdrawal writes nothing.
	root, err = f.store.RootHash()
	require.NoError(t, err)
	require.NoError(t, f.records.withdraw(f.context, f.d, f.withdrawProof()))
	after, err := f.store.RootHash()
	require.NoError(t, err)
	require.Equal(t, root, after)
}

func TestQualSP238ADecisionWithoutItsStandingRecordIsNotInForce(t *testing.T) {
	// A state no product writer produces: a decision record planted without
	// the issuer's standing record (not initialised - no default).
	f := qualScopedNew(t)
	f.enroll(t)
	qualRecordPut(t, f.store, []byte(scopedAdmissionPrefix+"decision@"+string(f.id())), f.body())
	require.Empty(t, sp238Standing(t, f, f.d.issuer))

	require.ErrorIs(t, f.checkDecision(f.context, f.d), errScopedAdmission, "a consumer denies")
	require.ErrorIs(t, f.records.withdraw(f.context, f.d, f.withdrawProof()), errScopedAdmission, "a withdrawal is denied")
	require.Empty(t, sp238Tombstone(t, f, f.d), "and writes no permanent record")
	require.ErrorIs(t, f.records.admit(f.context, f.d, sp238AdmissionProof(f, f.d)), errScopedAdmission, "its exact repeat is denied")
	require.Empty(t, sp238Standing(t, f, f.d.issuer))
}

func TestQualSP238AStandingRecordOfAnyOtherValueIsNotInForce(t *testing.T) {
	for _, value := range [][]byte{{0}, make([]byte, 7), make([]byte, 9), binary.BigEndian.AppendUint64(nil, 2), sp238Withdrawn} {
		f := qualScopedNew(t)
		f.enroll(t)
		f.admit(t)
		qualRecordPut(t, f.store, []byte(sp238StandingKey(f, f.d.issuer)), value)
		require.ErrorIs(t, f.checkDecision(f.context, f.d), errScopedAdmission, "%x", value)
		second := sp238Version(f, "decision-2")
		require.ErrorIs(t, f.records.admit(f.context, second, sp238AdmissionProof(f, second)), errScopedAdmission, "%x", value)
	}
}
