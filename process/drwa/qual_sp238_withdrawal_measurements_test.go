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
// that issuer in that scope. Today the withdrawal's record is keyed by the
// decision's identity (scope, issuer, VERSION) and nothing else is read, so
// another version of the same issuer and scope, certified BEFORE the
// withdrawal, is retained after it and is in force. The correcting commit
// moves this test to the denial and says what it measured.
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

	// MEASURED: accepted, and in force.
	require.NoError(t, f.records.admit(f.context, other, held),
		"MEASURED TODAY (DEFECTS 41): another version of the withdrawn issuer in the same scope is admitted after the withdrawal")
	require.NoError(t, f.checkDecision(f.context, other),
		"MEASURED TODAY (DEFECTS 41): and it is in force")
	require.Equal(t, sp238DecisionBody(f, other),
		qualRegistryValue(t, f.store, scopedAdmissionPrefix+"decision@"+string(qualScopedHash("DECISION", f.scope, other.issuer, other.version))))
}

// MEASUREMENT (Lane S's review of the withdrawal mechanism, point 5) of what
// the product does TODAY; not an expectation: a withdrawal when the
// chain-global budget has no room for its record - in any of its three
// dimensions - is denied, and the admission stays in force. The correcting
// commit moves this test and says what it measured.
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
			// MEASURED TODAY: the withdrawal is DENIED for want of room and
			// the admission stays in force; nothing is written.
			require.ErrorIs(t, err, errScopedAdmission, "MEASURED TODAY: a withdrawal is denied when the budget has no room")
			require.NoError(t, still, "MEASURED TODAY: and the admission stays in force")
			after, rootErr := f.store.RootHash()
			require.NoError(t, rootErr)
			require.Equal(t, root, after)
			require.Empty(t, qualRegistryValue(t, f.store, scopedAdmissionPrefix+"withdrawn@"+string(f.id())))
		})
	}
}
