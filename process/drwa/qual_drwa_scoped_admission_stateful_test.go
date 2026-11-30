package drwa

import (
	"encoding/binary"
	"fmt"
	"testing"

	"github.com/multiversx/mx-chain-core-go/hashing/blake2b"
	"github.com/multiversx/mx-chain-core-go/marshal"
	"github.com/multiversx/mx-chain-go/common/holders"
	vmcommon "github.com/multiversx/mx-chain-vm-common-go"
	"github.com/stretchr/testify/require"
)

// Independent finite safety model: admitted/withdrawn facts only grow. Explore
// all depth-four words over admission, withdrawal, eligibility and local native
// persistence. Fixed synthetic mandates/time/budgets do not prove real ingress,
// appointment, finality, node restart, all-state capacity or unbounded progress.
func TestQualDRWAScopedAdmissionStateful(t *testing.T) {
	const alphabet = "AWQK"
	const depth = 4
	const traces = 256 // 4^4; prefixes are observed after every action
	for number := 0; number < traces; number++ {
		word := make([]byte, depth)
		remaining := number
		for i := depth - 1; i >= 0; i-- {
			word[i] = alphabet[remaining%len(alphabet)]
			remaining /= len(alphabet)
		}
		t.Run(string(word), func(t *testing.T) {
			f := qualScopedNew(t)
			t.Cleanup(func() { require.NoError(t, f.store.Close()) })
			f.enroll(t)
			admitted, withdrawn := false, false
			probe := func() error {
				return f.boundary.Execute(func() (*vmcommon.VMOutput, error) {
					return nil, f.checkDecision(f.context, f.d)
				})
			}
			for step, action := range word {
				label := fmt.Sprintf("%s step%d %c", word, step, action)
				before, err := f.store.RootHash()
				require.NoError(t, err)
				journalBefore := f.store.JournalLen()
				unchanged := false
				switch action {
				case 'A':
					unchanged = admitted
					err = f.records.admit(f.context, f.d, f.mandates.proof("ADMISSION", f.d.authority, qualScopedHash("ADMISSION", f.body())))
					if withdrawn {
						// Owner decision entry 50, B14 (entry 21 D-4): the repeat of a
						// withdrawn decision is refused; it used to return success.
						require.ErrorIs(t, err, errScopedAdmission, label)
					} else {
						require.NoError(t, err, label)
					}
					admitted = true // duplicate never clears withdrawn
				case 'W':
					unchanged = !admitted || withdrawn
					err = f.records.withdraw(f.context, f.d, f.withdrawProof())
					if admitted {
						require.NoError(t, err, label)
						withdrawn = true
					} else {
						require.Error(t, err, label)
					}
				case 'Q':
					unchanged = true
					err = probe()
					if admitted && !withdrawn {
						require.NoError(t, err, label)
					} else {
						require.Error(t, err, label)
					}
				case 'K':
					roots, _, e := f.boundary.Commit()
					require.NoError(t, e, label)
					require.Len(t, roots, 1)
					require.Equal(t, before, roots[0], label)
					require.NoError(t, f.store.RecreateTrie(holders.NewDefaultRootHashesHolder(roots[0])), label)
					require.Zero(t, f.store.JournalLen(), label)
					f.boundary, err = NewRollbackContainment(f.store)
					require.NoError(t, err)
					f.records, err = newScopedAdmissionRecords(f.store, f.boundary,
						&marshal.GogoProtoMarshalizer{}, blake2b.NewBlake2b(), []byte("fixture-domain"),
						scopedAdmissionLimits{4096, 100, 1 << 20, 100}, f.mandates, qualClockSource(f.clock, f.store))
					require.NoError(t, err)
				}
				after, err := f.store.RootHash()
				require.NoError(t, err)
				if unchanged || action == 'K' {
					require.Equal(t, before, after, label)
				}
				if unchanged {
					require.Equal(t, journalBefore, f.store.JournalLen(), label)
				}

				// Independent expected state is never decoded from the component.
				// Each prefix must agree, including withdrawal→commit→replay.
				journalAfter := f.store.JournalLen()
				err = probe()
				if admitted && !withdrawn {
					require.NoError(t, err, label)
				} else {
					require.Error(t, err, label)
				}
				require.Equal(t, journalAfter, f.store.JournalLen(), label)
				observedRoot, err := f.store.RootHash()
				require.NoError(t, err)
				require.Equal(t, after, observedRoot, label)
				budget := qualRegistryValue(t, f.store, "ELRONDDRWA@scopedAdmission@budget")
				require.Len(t, budget, 32)
				// Owner decision 128: the planted budget counts the genesis
				// exempt record too. Before: 3.
				expectedCount := uint64(4) // budget + exempt record + initial body + current pointer
				// CHANGED under owner decision 114 item 8 (with items 7 and
				// decision 117). Before: admitted +1 (the decision) and
				// withdrawn +1 (its withdrawal record). Now an admission
				// retains the decision and its issuer's standing record and
				// reserves its withdrawal record's room: +3; the withdrawal
				// writes into that reserved room: +0.
				if admitted {
					expectedCount += 3
				}
				require.Equal(t, expectedCount, binary.BigEndian.Uint64(budget[:8]), label)
			}
		})
	}
}
