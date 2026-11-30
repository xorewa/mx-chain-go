package drwa

import (
	"encoding/binary"
	"testing"

	"github.com/stretchr/testify/require"
)

func sp238DecisionBody(f *qualScopedFixture, d scopedAdmissionDecision) []byte {
	return qualRecordFrame(f.scope, d.issuer, d.version, d.commitment, d.authority,
		binary.BigEndian.AppendUint64(nil, uint64(d.validUntil)))
}

func sp238AdmissionProof(f *qualScopedFixture, d scopedAdmissionDecision) []byte {
	return f.mandates.proof("ADMISSION", d.authority, qualScopedHash("ADMISSION", sp238DecisionBody(f, d)))
}

// MEASUREMENT of DEFECTS 41, at the writer, of what the product does TODAY;
// not an expectation. Owner entry 102, answer 4: "A, with exact scoped
// withdrawal and lawful re-admission." - a withdrawal covers every version of
// that issuer in that scope. WHAT THIS PINNED (5caad12b2b): the withdrawal's
// record was keyed by the decision's identity (scope, issuer, VERSION) only,
// so another version of the same issuer and scope, certified BEFORE the
// withdrawal, was retained after it and was in force. MOVED by the
// correcting commit (the issuer's standing record): it is now refused and
// writes nothing.
func TestQualSP238MEASUREMENTAWithdrawalCoversOnlyTheNamedVersionOfTheIssuer(t *testing.T) {
	f := qualScopedNew(t)
	f.enroll(t)
	f.admit(t)
	other := f.d
	other.version = []byte("decision-2")
	// Certified before the withdrawal exists.
	held := sp238AdmissionProof(f, other)

	require.NoError(t, f.records.withdraw(f.context, f.d, f.withdrawProof()))
	require.Error(t, f.checkDecision(f.context, f.d), "the named version is out of force")
	require.Error(t, f.records.admit(f.context, f.d, sp238AdmissionProof(f, f.d)), "and its repeat is refused")

	// Before the correction: admitted and in force. Now: refused, nothing
	// written.
	require.ErrorIs(t, f.records.admit(f.context, other, held), errScopedAdmission,
		"DEFECTS 41 corrected: another version of the withdrawn issuer in the same scope is refused after the withdrawal")
	require.Error(t, f.checkDecision(f.context, other))
	require.Empty(t,
		qualRegistryValue(t, f.store, scopedAdmissionPrefix+"decision@"+string(qualScopedHash("DECISION", f.scope, other.issuer, other.version))))
}

// WHAT THIS PINNED (5caad12b2b; Lane S's review, point 5; DEFECTS 46): a
// withdrawal when the chain-global budget had no room for its record - in
// any of its three dimensions - was DENIED, and the admission stayed in
// force. MOVED by the correcting commit (owner decisions 106, 114 item 7,
// 117): the withdrawal goes through in each dimension, the admission is out
// of force, and the withdrawal is counted in the second budget record.
func TestQualSP238MEASUREMENTAWithdrawalWhenTheBudgetHasNoRoom(t *testing.T) {
	for _, full := range []string{"room (control)", "count", "bytes", "rate"} {
		t.Run(full, func(t *testing.T) {
			f := qualScopedNew(t)
			f.enroll(t)
			f.admit(t)
			_, err := f.store.Commit()
			require.NoError(t, err)
			budget := append([]byte{}, qualRegistryValue(t, f.store, scopedAdmissionPrefix+"budget")...)
			require.Len(t, budget, 32)
			t.Logf("SP238_WITHDRAWAL_BUDGET before: records %d, bytes %d, epoch %d, rate %d", binary.BigEndian.Uint64(budget),
				binary.BigEndian.Uint64(budget[8:]), binary.BigEndian.Uint64(budget[16:]), binary.BigEndian.Uint64(budget[24:]))
			// The fixture's limits: 100 records, 1<<20 bytes, 100 writes an epoch.
			switch full {
			case "count":
				binary.BigEndian.PutUint64(budget, 100)
			case "bytes":
				binary.BigEndian.PutUint64(budget[8:], 1<<20)
			case "rate":
				binary.BigEndian.PutUint64(budget[16:], 10)
				binary.BigEndian.PutUint64(budget[24:], 100)
			}
			qualRecordPut(t, f.store, []byte(scopedAdmissionPrefix+"budget"), budget)
			_, err = f.store.Commit()
			require.NoError(t, err)
			f.boundary, err = NewRollbackContainment(f.store)
			require.NoError(t, err)
			f.records.boundary = f.boundary
			require.NoError(t, f.checkDecision(f.context, f.d), "in force before the withdrawal")

			root, err := f.store.RootHash()
			require.NoError(t, err)
			err = f.records.withdraw(f.context, f.d, f.withdrawProof())
			still := f.checkDecision(f.context, f.d)
			t.Logf("SP238_WITHDRAWAL_BUDGET %s: withdraw error %v; the decision afterwards: %v", full, err, still)
			if full == "room (control)" {
				// The same steps with the budget left as it was: withdrawn.
				require.NoError(t, err)
				require.Error(t, still)
				return
			}
			// Before the correction: DENIED, the admission in force, nothing
			// written. Now: withdrawn, and counted.
			require.NoError(t, err, "DEFECTS 46 corrected: a withdrawal is not refused because the budget is full")
			require.Error(t, still, "the admission is out of force")
			require.NotEqual(t, root, sp238Root(t, f))
			require.Equal(t, f.body(), qualRegistryValue(t, f.store, scopedAdmissionPrefix+"withdrawn@"+string(f.id())))
			require.Equal(t, budget, qualRegistryValue(t, f.store, scopedAdmissionPrefix+"budget"), "the budget record is not written by it")
			_, count, _ := sp238Exempt(t, f)
			require.Equal(t, uint64(1), count, "counted in the second record")
		})
	}
}
