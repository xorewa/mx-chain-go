package drwa

import (
	"bytes"
	"encoding/binary"
	"errors"
	"fmt"
	"testing"

	"github.com/multiversx/mx-chain-go/common/holders"
	"github.com/stretchr/testify/require"
)

// T13 model03, DEVELOPMENT ONLY. The existing trusted SUCCESSOR fixture
// assumes lawful succession; it is not actual C02 recovery evidence or a
// successor-possession verifier. Current rosters/mandates are explicit synthetic
// inputs. Native signatures, protected storage and journal rollback are real.
func qualScopedSuccessors(t *testing.T, f *qualScopedFixture, count int) []byte {
	t.Helper()
	current := bytes.Clone(f.d.authority)
	for n := 1; n <= count; n++ {
		body := []byte(fmt.Sprintf("explicit synthetic successor %d", n))
		next := qualScopedHash("VERSION", f.scope, current, body)
		// The pre-established synthetic SUCCESSOR purpose is distinct from
		// admission. The unavailable old admission roster supplies no signature.
		require.NoError(t, f.records.install(f.context, f.d.owner, f.d.program, current, body,
			f.mandates.proof("SUCCESSOR", current, next)))
		role := w03SignatureProof(t, 5, 3, []uint64{0, 1, 2})
		require.NotEqual(t, f.mandates.roles["ADMISSION"].members, role.members)
		f.mandates.roles["ADMISSION"] = role
		// Explicit separate WITHDRAW mandate on the same current roster.
		f.mandates.roles["WITHDRAW"] = role
		current = next
	}
	return current
}

func qualScopedCurrentWithdrawal(f *qualScopedFixture, current []byte) []byte {
	return f.mandates.proof("WITHDRAW", current,
		qualScopedHash("WITHDRAW", f.scope, f.id(), f.body(), current))
}

func TestQualDRWAScopedAdmissionSuccessorWithdrawal(t *testing.T) {
	for _, successionCount := range []int{1, 2} {
		for _, fault := range []string{"none", "old-coordinate", "old-roster-current-message", "admission-purpose", "missing-mandate", "bad-signature", "save"} {
			t.Run(fmt.Sprintf("successors_%d/%s", successionCount, fault), func(t *testing.T) {
				f := qualScopedNew(t)
				f.enroll(t)
				f.admit(t)
				require.NoError(t, f.checkDecision(f.context, f.d))
				oldProof, oldRole := f.withdrawProof(), f.mandates.roles["WITHDRAW"]
				current := qualScopedSuccessors(t, f, successionCount)
				require.Error(t, f.checkDecision(f.context, f.d), "old admission is stale before any withdrawal")
				other := f.d
				other.version, other.authority = []byte("unrelated-current-decision"), current
				otherBody := qualRecordFrame(f.scope, other.issuer, other.version, other.commitment, current,
					binary.BigEndian.AppendUint64(nil, uint64(other.validUntil)))
				require.NoError(t, f.records.admit(f.context, other,
					f.mandates.proof("ADMISSION", current, qualScopedHash("ADMISSION", otherBody))))
				require.NoError(t, f.checkDecision(f.context, other))
				// Added under owner decision 114 item 8: another issuer's
				// decision under the same current authority, for isolation.
				stranger := other
				stranger.issuer = bytes.Repeat([]byte{7}, 32)
				strangerBody := qualRecordFrame(f.scope, stranger.issuer, stranger.version, stranger.commitment, current,
					binary.BigEndian.AppendUint64(nil, uint64(stranger.validUntil)))
				require.NoError(t, f.records.admit(f.context, stranger,
					f.mandates.proof("ADMISSION", current, qualScopedHash("ADMISSION", strangerBody))))
				proof := qualScopedCurrentWithdrawal(f, current)
				withdrawDigest := qualScopedHash("WITHDRAW", f.scope, f.id(), f.body(), current)
				currentMandate := f.mandates.roles["WITHDRAW"]
				nativeFault := errors.New("successor withdrawal native save fault")
				switch fault {
				case "old-coordinate":
					proof = oldProof
				case "old-roster-current-message":
					oldRole.digest = qualScopedHash("MANDATE", []byte("WITHDRAW"), f.scope, current, withdrawDigest)
					oldRole.sign(t)
					proof = qualRecordFrame(oldRole.signatures...)
				case "admission-purpose":
					proof = f.mandates.proof("ADMISSION", current, withdrawDigest)
				case "missing-mandate":
					delete(f.mandates.roles, "WITHDRAW")
				case "bad-signature":
					proof[len(proof)-1] ^= 1
				case "save":
					f.store.saveErr = nativeFault
				}
				before, err := f.store.RootHash()
				require.NoError(t, err)
				journal := f.store.JournalLen()
				budget := qualRegistryValue(t, f.store, scopedAdmissionPrefix+"budget")
				if fault != "none" {
					err = f.records.withdraw(f.context, f.d, proof)
					require.Error(t, err)
					if fault == "save" {
						require.ErrorIs(t, err, nativeFault)
					}
					after, e := f.store.RootHash()
					require.NoError(t, e)
					require.Equal(t, before, after)
					require.Equal(t, journal, f.store.JournalLen())
					require.Equal(t, budget, qualRegistryValue(t, f.store, scopedAdmissionPrefix+"budget"))
					require.Empty(t, qualRegistryValue(t, f.store, scopedAdmissionPrefix+"withdrawn@"+string(f.id())))
					require.NoError(t, f.checkDecision(f.context, other))
					f.store.saveErr = nil
					f.mandates.roles["WITHDRAW"] = currentMandate
				}
				require.NoError(t, f.records.withdraw(f.context, f.d, qualScopedCurrentWithdrawal(f, current)))
				require.Equal(t, f.body(), qualRegistryValue(t, f.store, scopedAdmissionPrefix+"decision@"+string(f.id())))
				require.Equal(t, f.body(), qualRegistryValue(t, f.store, scopedAdmissionPrefix+"withdrawn@"+string(f.id())))
				// CHANGED under owner decision 114 item 8 (with item 7 and
				// decision 117). Before: 6+successionCount records, and the
				// other version of the SAME issuer asserted in force after the
				// withdrawal. Now the issuer's standing record and the two
				// decisions' reserved withdrawal records are counted (+3), the
				// withdrawal record goes into its reserved room (-1), and the
				// other ISSUER's decision added for isolation retains its
				// decision and standing record and reserves its withdrawal
				// record (+3): 11+n. The other version is out of force
				// (decision 102, answer 4); the other issuer's stays in force.
				// Owner decision 128: + the genesis exempt record the planted
				// budget now counts. Before this decision: 11+n.
				require.Equal(t, uint64(12+successionCount), binary.BigEndian.Uint64(qualRegistryValue(t, f.store, scopedAdmissionPrefix+"budget")))
				require.Error(t, f.checkDecision(f.context, other), "another version of the withdrawn issuer is out of force")
				require.NoError(t, f.checkDecision(f.context, stranger), "another issuer's decision stays in force")
				roots, _, err := f.boundary.Commit()
				require.NoError(t, err)
				require.NoError(t, f.store.RecreateTrie(holders.NewDefaultRootHashesHolder(roots[0])))
				f.boundary, err = NewRollbackContainment(f.store)
				require.NoError(t, err)
				f.records.boundary = f.boundary
				require.Equal(t, f.body(), qualRegistryValue(t, f.store, scopedAdmissionPrefix+"withdrawn@"+string(f.id())))
				// The same change after the restart. Before:
				// require.NoError(t, f.checkDecision(f.context, other)).
				require.Error(t, f.checkDecision(f.context, other), "after the restart: still out of force")
				require.NoError(t, f.checkDecision(f.context, stranger), "after the restart: still in force")
				journal = f.store.JournalLen()
				budget = qualRegistryValue(t, f.store, scopedAdmissionPrefix+"budget")
				require.NoError(t, f.records.withdraw(f.context, f.d, qualScopedCurrentWithdrawal(f, current)))
				f.enroll(t) // retained enrollment cannot move the pointer backward
				require.Equal(t, journal, f.store.JournalLen())
				require.Equal(t, budget, qualRegistryValue(t, f.store, scopedAdmissionPrefix+"budget"))
				after, err := f.store.RootHash()
				require.NoError(t, err)
				require.Equal(t, roots[0], after)
				account, err := f.records.codec.state.systemAccount()
				require.NoError(t, err)
				actualCurrent, err := f.records.current(account, f.scope)
				require.NoError(t, err)
				require.Equal(t, current, actualCurrent)
				require.Error(t, f.checkDecision(f.context, f.d))
			})
		}
	}
}

func TestQualDRWAScopedAdmissionWithdrawnBeforeSuccessor(t *testing.T) {
	for _, successionCount := range []int{1, 2} {
		t.Run(fmt.Sprintf("successors_%d", successionCount), func(t *testing.T) {
			f := qualScopedNew(t)
			f.enroll(t)
			f.admit(t)
			require.NoError(t, f.records.withdraw(f.context, f.d, f.withdrawProof()))
			current := qualScopedSuccessors(t, f, successionCount)
			before, err := f.store.RootHash()
			require.NoError(t, err)
			journal := f.store.JournalLen()
			budget := qualRegistryValue(t, f.store, scopedAdmissionPrefix+"budget")
			require.NoError(t, f.records.withdraw(f.context, f.d, qualScopedCurrentWithdrawal(f, current)))
			require.Error(t, f.records.admit(f.context, f.d,
				f.mandates.proof("ADMISSION", f.d.authority, qualScopedHash("ADMISSION", f.body()))))
			require.Equal(t, f.body(), qualRegistryValue(t, f.store, scopedAdmissionPrefix+"withdrawn@"+string(f.id())))
			require.Equal(t, budget, qualRegistryValue(t, f.store, scopedAdmissionPrefix+"budget"))
			require.Equal(t, journal, f.store.JournalLen())
			after, err := f.store.RootHash()
			require.NoError(t, err)
			require.Equal(t, before, after)
			require.Error(t, f.checkDecision(f.context, f.d))
		})
	}
}
