package drwa

import (
	"bytes"
	"encoding/binary"
	"testing"

	"github.com/stretchr/testify/require"
)

// The read-only form of the pair's writer (SP2-38, for the enrolment
// operation; owner decision 77, rule A: every check of a lease-bound
// operation is made before the lease's first write, so that a refusal is an
// ordinary denial). checkInitialPurposePair makes every check of
// installInitialPurposePair - the budget's included - and writes nothing.
//
// Shown here, on the earlier rows' own fixture (qualInitialPair, unchanged):
// for the success case, for an exact repeat and for each refusal the writer's
// own denial test lists, the read-only form gives the verdict the writer
// gives, and leaves the journal's length and the root as they were.
func sp238CheckInitialPair(f *qualScopedFixture, g []byte, args, proofs [][]byte, bodies *authorityBodyCodec, approval *registrationApprovalCodec) error {
	return f.records.checkInitialPurposePair(f.context, f.d.owner, g, args, proofs, bodies, approval, []byte("admission\x00opaque"), []byte("independent\xc3\xa9"))
}

func TestQualSP238TheReadOnlyFormOfTheEnrolmentWritesNothingAndDecidesAsTheWriter(t *testing.T) {
	faults := []string{"none (the success case)", "arity", "wrong_owner", "programme", "missing_original", "changed_original", "a_proof", "c_proof",
		"missing_enroll", "enroll_swap", "enroll_oversize", "partial_version", "partial_head", "corrupt_head", "conflicting_body", "rotated",
		"count", "bytes", "rate", "bad_budget", "expired", "closed"}
	refused := 0
	for _, fault := range faults {
		t.Run(fault, func(t *testing.T) {
			build := func() (*qualScopedFixture, []byte, [][]byte, [][]byte, *authorityBodyCodec, *registrationApprovalCodec) {
				f, g, args, proofs, bodies, approval := qualInitialPair(t)
				writes := qualInitialWrites(t, f)
				switch fault {
				case "arity":
					args = args[:2]
				case "wrong_owner":
					f.d.owner = bytes.Repeat([]byte{9}, 32)
				case "programme":
					args[0] = []byte("other")
				case "missing_original":
					qualRecordPut(t, f.store, append([]byte(scopedAdmissionPrefix+"initial@"), qualRecordFrame(f.d.owner, f.d.program)...), nil)
				case "changed_original":
					g[len(g)-1] ^= 1
				case "a_proof":
					args[1] = args[2]
				case "c_proof":
					args[2] = args[1]
				case "missing_enroll":
					delete(f.mandates.roles, "ENROLL")
				case "enroll_swap":
					proofs[0], proofs[1] = proofs[1], proofs[0]
				case "enroll_oversize":
					proofs[0] = make([]byte, 4097)
				case "partial_version":
					qualRecordPut(t, f.store, writes[0].key, writes[0].value)
				case "partial_head":
					qualRecordPut(t, f.store, writes[1].key, writes[1].value)
				case "corrupt_head":
					qualRecordPut(t, f.store, writes[1].key, []byte("broken"))
				case "conflicting_body":
					qualRecordPut(t, f.store, writes[0].key, append(bytes.Clone(writes[0].value), 0))
				case "rotated":
					qualRecordPut(t, f.store, writes[1].key, qualRecordFrame(f.scope, bytes.Repeat([]byte{9}, 32)))
				case "count":
					f.records.limits.records = 5
				case "bytes":
					var delta uint64
					for _, w := range writes {
						delta += uint64(len(w.key) + len(w.value))
					}
					f.records.limits.retainedBytes = binary.BigEndian.Uint64(qualRegistryValue(t, f.store, scopedAdmissionPrefix+"budget")[8:]) + delta - 1
				case "rate":
					f.records.limits.newRecordsPerEpoch = 5
				case "bad_budget":
					qualRecordPut(t, f.store, []byte(scopedAdmissionPrefix+"budget"), []byte{1})
				case "expired":
					args[1] = qualInitialEnvelope(t, false, 90, 99)
				case "closed":
					f.clock.Reset()
				}
				_, err := f.store.Commit()
				require.NoError(t, err)
				f.boundary, err = NewRollbackContainment(f.store)
				require.NoError(t, err)
				f.records.boundary = f.boundary
				return f, g, args, proofs, bodies, approval
			}

			// The read-only form.
			f, g, args, proofs, bodies, approval := build()
			root, err := f.store.RootHash()
			require.NoError(t, err)
			checked := sp238CheckInitialPair(f, g, args, proofs, bodies, approval)
			after, err := f.store.RootHash()
			require.NoError(t, err)
			require.Equal(t, root, after, "the read-only form writes nothing")
			require.Zero(t, f.store.JournalLen(), "and leaves no journal entry")

			// The writer, on a world built the same way.
			w, wg, wargs, wproofs, wbodies, wapproval := build()
			written := qualInitialInstall(w, wg, wargs, wproofs, wbodies, wapproval)
			require.Equal(t, written == nil, checked == nil, "the same verdict: read-only %v, writer %v", checked, written)
			if fault == "none (the success case)" {
				require.NoError(t, checked)
				// After the check the writer still writes, on the SAME world.
				require.NoError(t, qualInitialInstall(f, g, args, proofs, bodies, approval))
				for _, record := range qualInitialWrites(t, f) {
					require.Equal(t, record.value, qualRegistryValue(t, f.store, string(record.key)))
				}
				// An exact repeat, read-only: accepted, nothing written.
				root, err = f.store.RootHash()
				require.NoError(t, err)
				journal := f.store.JournalLen()
				require.NoError(t, sp238CheckInitialPair(f, g, args, proofs, bodies, approval))
				after, err = f.store.RootHash()
				require.NoError(t, err)
				require.Equal(t, root, after)
				require.Equal(t, journal, f.store.JournalLen())
				return
			}
			require.Error(t, checked)
			refused++
		})
	}
	require.Equal(t, len(faults)-1, refused, "every listed fault is refused by the read-only form")
	require.ErrorIs(t, (*scopedAdmissionRecords)(nil).checkInitialPurposePair(nil, nil, nil, nil, nil, nil, nil, nil, nil), errScopedAdmission)
}
