package drwa

import (
	"encoding/binary"
	"math"
	"testing"

	vmcommon "github.com/multiversx/mx-chain-vm-common-go"
	"github.com/stretchr/testify/require"
)

// Contract section 6 (Claude A's list from the CI-form coverage of
// ca41e66ef5): two of LANE E's functions, tested by Lane S at Claude A's
// direction while Lane E builds the enrolment install. Tests only; Lane E's
// files are not changed.
//   - *scopedAdmissionRecords.retainWithdrawal 17/19: L343-345 (the withdrawals'
//     count at its maximum; no writes; an empty permanent record) and L353-355
//     (the permanent record already present; a rewrite that is new or of
//     another size). Each refuses with errScopedAdmission and writes nothing.
//   - *scopedAdmissionRecords.withdrawOwned 6/8: L811-813 (no records, no
//     operation) and L816-818 (prepareWithdraw refusing at its preparation,
//     inside the owned write). Through the product the second is preceded by the same check
//     read-only (admissionWithdrawal.go L158-163), so a decision the check
//     refuses never reaches it there; here the owned path is called directly,
//     as its contract stands alone.

func qualCICovWithdrawalWorld(t *testing.T) (*qualScopedFixture, uint32) {
	t.Helper()
	f := qualScopedNew(t)
	f.enroll(t)
	f.admit(t)
	_, epoch, err := scopedAdmissionTime(f.context)
	require.NoError(t, err)
	return f, epoch
}

func TestQualCICovRetainWithdrawalRefusesWhatItCannotRetainTruthfully(t *testing.T) {
	tombstone := func(f *qualScopedFixture) scopedAdmissionWrite {
		return f.records.tombstone(qualScopedHash("DECISION", f.scope, f.d.issuer, f.d.version), []byte("decision body"))
	}
	standing := func(f *qualScopedFixture) scopedAdmissionWrite {
		return scopedAdmissionWrite{[]byte(sp238StandingKey(f, f.d.issuer)), scopedStandingWithdrawn}
	}
	for name, c := range map[string]struct {
		before func(t *testing.T, f *qualScopedFixture, epoch uint32)
		writes func(f *qualScopedFixture) []scopedAdmissionWrite
	}{
		"the withdrawals' count of the epoch at its maximum": {
			before: func(t *testing.T, f *qualScopedFixture, epoch uint32) {
				record := make([]byte, 16)
				binary.BigEndian.PutUint64(record, uint64(epoch))
				binary.BigEndian.PutUint64(record[8:], math.MaxUint64)
				sp238PlantBase(t, f, sp238ExemptKey, record)
			},
			writes: func(f *qualScopedFixture) []scopedAdmissionWrite {
				return []scopedAdmissionWrite{tombstone(f), standing(f)}
			},
		},
		"no write": {writes: func(*qualScopedFixture) []scopedAdmissionWrite { return nil }},
		"an empty permanent record": {writes: func(f *qualScopedFixture) []scopedAdmissionWrite {
			w := tombstone(f)
			w.value = nil
			return []scopedAdmissionWrite{w}
		}},
		"the permanent record already present": {writes: func(f *qualScopedFixture) []scopedAdmissionWrite {
			// The issuer's standing record exists: as the first write it is
			// not new.
			return []scopedAdmissionWrite{{[]byte(sp238StandingKey(f, f.d.issuer)), scopedStandingWithdrawn}}
		}},
		"a second write that is new": {writes: func(f *qualScopedFixture) []scopedAdmissionWrite {
			return []scopedAdmissionWrite{tombstone(f), {[]byte(scopedAdmissionPrefix + "a record that does not exist"), []byte("x")}}
		}},
		"a rewrite of another size": {writes: func(f *qualScopedFixture) []scopedAdmissionWrite {
			return []scopedAdmissionWrite{tombstone(f), {[]byte(sp238StandingKey(f, f.d.issuer)), append(append([]byte{}, scopedStandingWithdrawn...), 0)}}
		}},
	} {
		t.Run(name, func(t *testing.T) {
			f, epoch := qualCICovWithdrawalWorld(t)
			if c.before != nil {
				c.before(t, f, epoch)
			}
			account, err := f.records.codec.state.systemAccount()
			require.NoError(t, err)
			root, journal := sp238Root(t, f), f.store.JournalLen()
			for _, apply := range []bool{false, true} {
				require.ErrorIs(t, f.records.retainWithdrawal(account, epoch, apply, c.writes(f)...), errScopedAdmission, "apply %t", apply)
			}
			require.Equal(t, root, sp238Root(t, f), "nothing written")
			require.Equal(t, journal, f.store.JournalLen())
		})
	}
	// The control: the withdrawal's own writes are retained, its count moves
	// by one.
	f, epoch := qualCICovWithdrawalWorld(t)
	account, err := f.records.codec.state.systemAccount()
	require.NoError(t, err)
	require.NoError(t, f.records.retainWithdrawal(account, epoch, true, tombstone(f), standing(f)))
	_, count, present := sp238Exempt(t, f)
	require.True(t, present)
	require.EqualValues(t, 1, count)
}

func TestQualCICovWithdrawOwnedRefusesWithoutItsOwnersOrADecisionItCannotWithdraw(t *testing.T) {
	f, _ := qualCICovWithdrawalWorld(t)
	require.ErrorIs(t, (*scopedAdmissionRecords)(nil).withdrawOwned(nil, f.context, f.d, f.withdrawProof()), errScopedAdmission, "no records")
	require.ErrorIs(t, f.records.withdrawOwned(nil, f.context, f.d, f.withdrawProof()), errScopedAdmission, "no operation")

	root := sp238Root(t, f)
	other := sp238Issuer(f, 9) // never admitted: prepareWithdraw refuses it
	var inner error
	require.Error(t, f.boundary.executeOwned(func(operation *rollbackOperation) ([]*vmcommon.VMOutput, error) {
		inner = f.records.withdrawOwned(operation, f.context, other, sp238WithdrawProofOf(f, other))
		return nil, inner
	}))
	require.Error(t, inner, "refused inside the owned write")
	require.Equal(t, root, sp238Root(t, f), "nothing written")
	require.Empty(t, qualRegistryValue(t, f.store, sp238TombstoneKey(f, other)))

	// Refused at the withdrawal's preparation (no evidence, prepareWithdraw
	// L830): the owned write returns that refusal (L816-818), nothing written.
	var prepared error
	require.Error(t, f.boundary.executeOwned(func(operation *rollbackOperation) ([]*vmcommon.VMOutput, error) {
		prepared = f.records.withdrawOwned(operation, f.context, f.d, nil)
		return nil, prepared
	}))
	require.ErrorIs(t, prepared, errScopedAdmission)
	require.Equal(t, root, sp238Root(t, f), "nothing written")
	require.Empty(t, qualRegistryValue(t, f.store, sp238TombstoneKey(f, f.d)))

	// The control: the admitted decision is withdrawn through the owned path.
	require.NoError(t, f.boundary.executeOwned(func(operation *rollbackOperation) ([]*vmcommon.VMOutput, error) {
		return nil, f.records.withdrawOwned(operation, f.context, f.d, f.withdrawProof())
	}))
	require.NotEmpty(t, qualRegistryValue(t, f.store, sp238TombstoneKey(f, f.d)))
}
