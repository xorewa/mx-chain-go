package drwa

import (
	"bytes"
	"encoding/binary"
	"testing"

	"github.com/multiversx/mx-chain-core-go/data/block"
	"github.com/stretchr/testify/require"
)

// The correction of DEFECTS 46 with 41 (owner decisions 106, 114 item 7 and
// 115; model page ENROLMENT_INGRESS_MODEL.md, additions eleven, twelve and
// fourteen). Written BEFORE the product change.
//
// Decision 106/114: an otherwise valid withdrawal is not refused because the
// budget is full. "The rate field and its guard stay untouched. The
// withdrawal count lives in a second record, and other writers are full when
// the sum reaches the limit." Decision 115: "it does not waive truthful
// accounting or integrity checks ... No unaccounted write or deliberately
// inaccurate counter is approved."
//
// The second record's grammar is fixed here, independently of the product:
// key "exempt" beside "budget"; value 16 bytes - the epoch (8) and the count
// (8) of withdrawal writes in that epoch; written at genesis at count zero
// (owner decision 117), never created later.

const sp238ExemptKey = scopedAdmissionPrefix + "exempt"
const sp238BudgetRecordKey = scopedAdmissionPrefix + "budget"

func sp238Exempt(t *testing.T, f *qualScopedFixture) (epoch, count uint64, present bool) {
	t.Helper()
	raw := qualRegistryValue(t, f.store, sp238ExemptKey)
	if len(raw) == 0 {
		return 0, 0, false
	}
	require.Len(t, raw, 16)
	return binary.BigEndian.Uint64(raw), binary.BigEndian.Uint64(raw[8:]), true
}

func sp238Budget(t *testing.T, f *qualScopedFixture) (count, size, epoch, rate uint64) {
	t.Helper()
	raw := qualRegistryValue(t, f.store, sp238BudgetRecordKey)
	require.Len(t, raw, 32)
	return binary.BigEndian.Uint64(raw), binary.BigEndian.Uint64(raw[8:]), binary.BigEndian.Uint64(raw[16:]), binary.BigEndian.Uint64(raw[24:])
}

// sp238PlantBase writes one record behind the product's back and makes it the
// committed base.
func sp238PlantBase(t *testing.T, f *qualScopedFixture, key string, value []byte) {
	t.Helper()
	qualRecordPut(t, f.store, []byte(key), value)
	_, err := f.store.Commit()
	require.NoError(t, err)
	f.boundary, err = NewRollbackContainment(f.store)
	require.NoError(t, err)
	f.records.boundary = f.boundary
}

func sp238SetBudget(t *testing.T, f *qualScopedFixture, change func(record []byte)) {
	t.Helper()
	record := append([]byte{}, qualRegistryValue(t, f.store, sp238BudgetRecordKey)...)
	require.Len(t, record, 32)
	change(record)
	sp238PlantBase(t, f, sp238BudgetRecordKey, record)
}

func sp238Issuer(f *qualScopedFixture, tag byte) scopedAdmissionDecision {
	d := f.d
	d.issuer = bytes.Repeat([]byte{tag}, 32)
	return d
}

func sp238DecisionKey(f *qualScopedFixture, d scopedAdmissionDecision) string {
	return scopedAdmissionPrefix + "decision@" + string(qualScopedHash("DECISION", f.scope, d.issuer, d.version))
}

func sp238TombstoneKey(f *qualScopedFixture, d scopedAdmissionDecision) string {
	return scopedAdmissionPrefix + "withdrawn@" + string(qualScopedHash("DECISION", f.scope, d.issuer, d.version))
}

func sp238Root(t *testing.T, f *qualScopedFixture) []byte {
	t.Helper()
	root, err := f.store.RootHash()
	require.NoError(t, err)
	return root
}

var sp238Full = map[string]func(record []byte){
	"records": func(record []byte) { binary.BigEndian.PutUint64(record, 100) },
	"bytes":   func(record []byte) { binary.BigEndian.PutUint64(record[8:], 1<<20) },
	"rate": func(record []byte) {
		binary.BigEndian.PutUint64(record[16:], 10)
		binary.BigEndian.PutUint64(record[24:], 100)
	},
}

// T1 - the measurement of DEFECTS 46 turned into the proof: with the budget
// at its limit in records, in bytes or in the epoch's rate, a withdrawal goes
// through; it is counted in the second record; its permanent record is
// written into the room reserved at the decision's admission, so the budget's
// own record is not changed by it.
func TestQualSP238AWithdrawalIsNotRefusedByAFullBudgetAndIsCounted(t *testing.T) {
	for dimension, fill := range sp238Full {
		t.Run(dimension, func(t *testing.T) {
			f := qualScopedNew(t)
			f.enroll(t)
			f.admit(t)
			epoch, count, present := sp238Exempt(t, f)
			require.True(t, present, "the second record exists from genesis; no admission creates or rewrites it")
			require.Zero(t, epoch)
			require.Zero(t, count)
			sp238SetBudget(t, f, fill)
			before := qualRegistryValue(t, f.store, sp238BudgetRecordKey)

			require.NoError(t, f.records.withdraw(f.context, f.d, f.withdrawProof()), "not refused by a full budget")
			require.Error(t, f.checkDecision(f.context, f.d), "out of force")
			require.Equal(t, f.body(), qualRegistryValue(t, f.store, sp238TombstoneKey(f, f.d)))
			require.Equal(t, before, qualRegistryValue(t, f.store, sp238BudgetRecordKey), "the budget record is not written: the room was reserved, the rate field is untouched")
			epoch, count, _ = sp238Exempt(t, f)
			require.Equal(t, uint64(10), epoch)
			require.Equal(t, uint64(1), count, "the withdrawal's write is counted")

			// T4 - the repeated withdrawal writes and counts nothing.
			root := sp238Root(t, f)
			require.NoError(t, f.records.withdraw(f.context, f.d, f.withdrawProof()))
			require.Equal(t, root, sp238Root(t, f))
		})
	}
}

// T2 - the exemption is the withdrawal's only: an admission at a full budget
// is denied in each dimension and writes nothing.
func TestQualSP238AnAdmissionAtAFullBudgetIsStillDenied(t *testing.T) {
	for dimension, fill := range sp238Full {
		t.Run(dimension, func(t *testing.T) {
			f := qualScopedNew(t)
			f.enroll(t)
			f.admit(t)
			sp238SetBudget(t, f, fill)
			other := sp238Issuer(f, 7)
			root := sp238Root(t, f)
			require.ErrorIs(t, f.records.admit(f.context, other, sp238AdmissionProof(f, other)), errScopedAdmission)
			require.Equal(t, root, sp238Root(t, f))
			require.Empty(t, qualRegistryValue(t, f.store, sp238DecisionKey(f, other)))
		})
	}
}

// T3 - the room of a decision's permanent withdrawal record is reserved at
// its admission: an admission whose records fit but whose reservation does
// not is denied and writes nothing; one byte more room, and it is admitted
// with the reservation counted.
func TestQualSP238AnAdmissionReservesTheRoomOfItsWithdrawalRecord(t *testing.T) {
	sizes := func(f *qualScopedFixture, d scopedAdmissionDecision) (records, reservation uint64) {
		body := uint64(len(sp238DecisionBody(f, d)))
		records = uint64(len(sp238DecisionKey(f, d))) + body + uint64(len(sp238StandingKey(f, d.issuer))) + 8
		return records, uint64(len(sp238TombstoneKey(f, d))) + body
	}
	for _, room := range []string{"one byte short of the reservation", "exactly the reservation"} {
		f := qualScopedNew(t)
		f.enroll(t)
		f.admit(t)
		other := sp238Issuer(f, 7)
		records, reservation := sizes(f, other)
		left := records + reservation
		if room == "one byte short of the reservation" {
			left--
		}
		sp238SetBudget(t, f, func(record []byte) { binary.BigEndian.PutUint64(record[8:], 1<<20-left) })
		count, size, _, rate := sp238Budget(t, f)
		root := sp238Root(t, f)
		err := f.records.admit(f.context, other, sp238AdmissionProof(f, other))
		if room == "one byte short of the reservation" {
			require.ErrorIs(t, err, errScopedAdmission, room)
			require.Equal(t, root, sp238Root(t, f), room)
			continue
		}
		require.NoError(t, err, room)
		afterCount, afterSize, _, afterRate := sp238Budget(t, f)
		require.Equal(t, count+3, afterCount, "the decision, its issuer's standing record and the reserved withdrawal record")
		require.Equal(t, size+records+reservation, afterSize)
		require.Equal(t, uint64(1<<20), afterSize, "the budget is exactly full")
		require.Equal(t, rate+2, afterRate, "the reservation does not advance the epoch's rate: two records are written")
		// ... and the withdrawal of that decision still goes through.
		require.NoError(t, f.records.withdraw(f.context, other, sp238WithdrawProofOf(f, other)))
		require.Equal(t, sp238DecisionBody(f, other), qualRegistryValue(t, f.store, sp238TombstoneKey(f, other)))
	}
}

// T5 - several withdrawals at a full rate all go through; every other writer
// of a NEW record is full in that epoch, on the sum of the rate and the
// withdrawals' count; a same-size rewrite passes as at a full rate today; the
// next epoch is free although the second record still holds the old epoch.
func TestQualSP238WithdrawalsCountAgainstTheEpochsRateForEveryOtherWriter(t *testing.T) {
	f := qualScopedNew(t)
	f.enroll(t)
	issuers := []scopedAdmissionDecision{sp238Issuer(f, 3), sp238Issuer(f, 4), sp238Issuer(f, 5)}
	for _, d := range issuers {
		require.NoError(t, f.records.admit(f.context, d, sp238AdmissionProof(f, d)))
	}
	_, _, _, rate := sp238Budget(t, f)
	// The epoch's rate limit is what has been written so far plus ONE.
	f.records.limits.newRecordsPerEpoch = rate + 1
	ask := func(write scopedAdmissionWrite) error {
		account, err := f.records.codec.state.systemAccount()
		require.NoError(t, err)
		_, epoch, err := scopedAdmissionTime(f.context)
		require.NoError(t, err)
		return f.records.admitsRecords(account, epoch, false, write)
	}
	fresh := scopedAdmissionWrite{[]byte(scopedAdmissionPrefix + "a new record of another writer"), []byte("value")}
	rewrite := scopedAdmissionWrite{[]byte(sp238StandingKey(f, issuers[2].issuer)), make([]byte, 8)}
	require.NoError(t, ask(fresh), "the control: one new record still fits the epoch")

	require.NoError(t, f.records.withdraw(f.context, issuers[0], sp238WithdrawProofOf(f, issuers[0])))
	require.ErrorIs(t, ask(fresh), errScopedAdmission, "rate + 1 withdrawal = the limit: full for a new record")
	require.NoError(t, ask(rewrite), "a same-size rewrite passes at a full epoch")
	require.NoError(t, f.records.withdraw(f.context, issuers[1], sp238WithdrawProofOf(f, issuers[1])), "a second withdrawal at a full epoch")
	_, count, _ := sp238Exempt(t, f)
	require.Equal(t, uint64(2), count)
	_, _, budgetEpoch, budgetRate := sp238Budget(t, f)
	require.Equal(t, uint64(10), budgetEpoch)
	require.Equal(t, rate, budgetRate, "the stored rate counts rate-checked writes only and never exceeds its limit")
	late := sp238Issuer(f, 6)
	require.ErrorIs(t, f.records.admit(f.context, late, sp238AdmissionProof(f, late)), errScopedAdmission, "an admission in the full epoch")

	// The next epoch: the second record still says epoch 10, the budget
	// record's rate epoch is still 10 - and the first ask succeeds.
	var err error
	f.context, err = f.clock.Begin(&block.MetaBlockV3{Epoch: 11, TimestampMs: 100})
	require.NoError(t, err)
	epoch, _, _ := sp238Exempt(t, f)
	require.Equal(t, uint64(10), epoch)
	require.NoError(t, ask(fresh))
	require.NoError(t, f.records.admit(f.context, late, sp238AdmissionProof(f, late)))
	// A withdrawal in the new epoch restarts the count.
	require.NoError(t, f.records.withdraw(f.context, issuers[2], sp238WithdrawProofOf(f, issuers[2])))
	epoch, count, _ = sp238Exempt(t, f)
	require.Equal(t, uint64(11), epoch)
	require.Equal(t, uint64(1), count)
}

// T6 - the counter is truthful (Lane S): after every step the budget's count
// and bytes equal what is retained plus what is reserved, computed here from
// the state under this file's own key grammar. On decisions admitted by the
// product only.
func TestQualSP238TheBudgetCountsWhatIsRetainedPlusWhatIsReserved(t *testing.T) {
	f := qualScopedNew(t)
	// The fixture's planted budget counts the budget record alone; a
	// genesis counts the second record too (owner decision 117). This
	// test's base is made as a genesis leaves it.
	sp238SetBudget(t, f, func(record []byte) {
		binary.BigEndian.PutUint64(record, 2)
		binary.BigEndian.PutUint64(record[8:], uint64(len(sp238BudgetRecordKey)+32+len(sp238ExemptKey)+16))
	})
	f.enroll(t)
	var decisions []scopedAdmissionDecision
	truthful := func(step string) {
		keys := []string{sp238BudgetRecordKey, sp238ExemptKey,
			scopedAdmissionPrefix + "version@" + string(f.d.authority),
			scopedAdmissionPrefix + "current@" + string(qualScopedHash("SCOPE", f.scope))}
		seen := map[string]bool{}
		var reservedCount, reservedBytes uint64
		for _, d := range decisions {
			keys = append(keys, sp238DecisionKey(f, d), sp238TombstoneKey(f, d))
			if standing := sp238StandingKey(f, d.issuer); !seen[standing] {
				seen[standing] = true
				keys = append(keys, standing)
			}
			if len(qualRegistryValue(t, f.store, sp238TombstoneKey(f, d))) == 0 {
				reservedCount++
				reservedBytes += uint64(len(sp238TombstoneKey(f, d)) + len(sp238DecisionBody(f, d)))
			}
		}
		var retainedCount, retainedBytes uint64
		for _, key := range keys {
			if value := qualRegistryValue(t, f.store, key); len(value) != 0 {
				retainedCount++
				retainedBytes += uint64(len(key) + len(value))
			}
		}
		count, size, _, _ := sp238Budget(t, f)
		require.Equal(t, retainedCount+reservedCount, count, "%s: records retained %d + reserved %d", step, retainedCount, reservedCount)
		require.Equal(t, retainedBytes+reservedBytes, size, "%s: bytes retained %d + reserved %d", step, retainedBytes, reservedBytes)
	}
	truthful("after the enrolment")
	admit := func(d scopedAdmissionDecision) {
		require.NoError(t, f.records.admit(f.context, d, sp238AdmissionProof(f, d)))
		decisions = append(decisions, d)
	}
	admit(f.d)
	truthful("one decision admitted")
	require.NoError(t, f.records.admit(f.context, f.d, sp238AdmissionProof(f, f.d)))
	truthful("its exact repeat")
	second := sp238Version(f, "decision-2")
	admit(second)
	truthful("a second version of the issuer")
	other := sp238Issuer(f, 7)
	admit(other)
	truthful("another issuer")
	require.NoError(t, f.records.withdraw(f.context, f.d, f.withdrawProof()))
	truthful("one version withdrawn")
	require.NoError(t, f.records.withdraw(f.context, f.d, f.withdrawProof()))
	truthful("its repeated withdrawal")
	require.NoError(t, f.records.withdraw(f.context, second, sp238WithdrawProofOf(f, second)))
	truthful("both versions withdrawn")
	// A withdrawal in a LATER epoch than its admission.
	var err error
	f.context, err = f.clock.Begin(&block.MetaBlockV3{Epoch: 12, TimestampMs: 100})
	require.NoError(t, err)
	require.NoError(t, f.records.withdraw(f.context, other, sp238WithdrawProofOf(f, other)))
	truthful("a withdrawal in a later epoch")
	epoch, count, _ := sp238Exempt(t, f)
	require.Equal(t, uint64(12), epoch)
	require.Equal(t, uint64(1), count)
}

// T9 (owner decision 115) - a missing or corrupt second record is an
// integrity failure with the disposition of the budget's own: the withdrawal
// is refused, NOTHING is written, both records are untouched - and the
// admission REMAINS IN FORCE in that corrupted state. Its lawful recovery is
// an owed engineering obligation (LAWFUL_RECOVERY_OWED.md); no test or
// product path here repairs it.
func TestQualSP238AWithdrawalMeetsACorruptSecondRecordAsAnIntegrityFailure(t *testing.T) {
	later := make([]byte, 16)
	binary.BigEndian.PutUint64(later, 11)
	for name, corrupt := range map[string]func(t *testing.T, f *qualScopedFixture){
		"the second record absent":         func(t *testing.T, f *qualScopedFixture) { sp238PlantBase(t, f, sp238ExemptKey, nil) },
		"the second record one byte short": func(t *testing.T, f *qualScopedFixture) { sp238PlantBase(t, f, sp238ExemptKey, make([]byte, 15)) },
		"the second record one byte long":  func(t *testing.T, f *qualScopedFixture) { sp238PlantBase(t, f, sp238ExemptKey, make([]byte, 17)) },
		"an epoch later than the block's":  func(t *testing.T, f *qualScopedFixture) { sp238PlantBase(t, f, sp238ExemptKey, later) },
		"the budget record absent":         func(t *testing.T, f *qualScopedFixture) { sp238PlantBase(t, f, sp238BudgetRecordKey, nil) },
		"the budget record one byte short": func(t *testing.T, f *qualScopedFixture) { sp238SetBudgetRaw(t, f, 31) },
		"the budget record of a count of zero": func(t *testing.T, f *qualScopedFixture) {
			sp238SetBudget(t, f, func(r []byte) { binary.BigEndian.PutUint64(r, 0) })
		},
		"the budget record of a later rate epoch": func(t *testing.T, f *qualScopedFixture) {
			sp238SetBudget(t, f, func(r []byte) { binary.BigEndian.PutUint64(r[16:], 11) })
		},
	} {
		t.Run(name, func(t *testing.T) {
			f := qualScopedNew(t)
			f.enroll(t)
			f.admit(t)
			corrupt(t, f)
			budget, exempt := qualRegistryValue(t, f.store, sp238BudgetRecordKey), qualRegistryValue(t, f.store, sp238ExemptKey)
			root, journal := sp238Root(t, f), f.store.JournalLen()
			require.ErrorIs(t, f.records.withdraw(f.context, f.d, f.withdrawProof()), errScopedAdmission, "the integrity failure's refusal")
			require.Equal(t, root, sp238Root(t, f), "nothing is written")
			require.Equal(t, journal, f.store.JournalLen())
			require.Equal(t, budget, qualRegistryValue(t, f.store, sp238BudgetRecordKey))
			require.Equal(t, exempt, qualRegistryValue(t, f.store, sp238ExemptKey))
			require.Empty(t, qualRegistryValue(t, f.store, sp238TombstoneKey(f, f.d)))
			// In all eight states, the budget record's four included: checkDecision
			// answers in force (measured by Lane S on b16d5b9115).
			require.NoError(t, f.checkDecision(f.context, f.d),
				"THE ADMISSION REMAINS IN FORCE in this corrupted state (owner decision 115); its recovery is owed, not improvised")
			other := sp238Issuer(f, 7)
			// Every other writer of a new record is refused there too.
			require.ErrorIs(t, f.records.admit(f.context, other, sp238AdmissionProof(f, other)), errScopedAdmission)
			require.Equal(t, root, sp238Root(t, f))
		})
	}
}

func sp238SetBudgetRaw(t *testing.T, f *qualScopedFixture, length int) {
	t.Helper()
	record := append([]byte{}, qualRegistryValue(t, f.store, sp238BudgetRecordKey)...)
	sp238PlantBase(t, f, sp238BudgetRecordKey, record[:length])
}
