package drwa

import (
	"fmt"
	"testing"

	"github.com/multiversx/mx-chain-core-go/core"
	"github.com/multiversx/mx-chain-core-go/hashing/blake2b"
	"github.com/multiversx/mx-chain-core-go/marshal"
	"github.com/stretchr/testify/require"

	"github.com/multiversx/mx-chain-go/state"
)

// DEFECTS item 36, the second lead: the creation of a phase inside another
// operation's write calls the host's Admission, which charges the chain's
// retained-record budget; a budget used up by the chain's history refuses
// there, inside the write. The read-only forms decide the same before any
// write: convergenceRecords.admitsCreate and the host's admitsAdmission.
//
// For every limit set of a sweep around the boundaries of each of the three
// limits, for a family without and a family with a single-use entitlement:
// the read-only verdict is the verdict of the creation itself - admitted
// exactly when the creation then succeeds - it writes nothing, and a refused
// creation's error is the read-only form's error. Each limit has at least one
// refused and one admitted value in the sweep.
func TestQualSP223ReadOnlyAdmissionDecidesWhatTheCreationDecides(t *testing.T) {
	type limit struct{ records, bytes, rate uint64 }
	ample := limit{1 << 20, 1 << 40, 1 << 20}
	var sweep []limit
	for records := uint64(1); records <= 6; records++ {
		sweep = append(sweep, limit{records, ample.bytes, ample.rate})
	}
	for _, bytes := range []uint64{1, 60, 120, 240, 480, 600, 720, 840, 960, 1200, 2400, 1 << 20} {
		sweep = append(sweep, limit{ample.records, bytes, ample.rate})
	}
	for rate := uint64(1); rate <= 5; rate++ {
		sweep = append(sweep, limit{ample.records, ample.bytes, rate})
	}
	for _, phase := range []struct{ family, phase string }{{ConvergenceFamilyRoot, "ROOT_FENCE_ACK"}, {ConvergenceFamilyContinuation, "continuation"}} {
		refused, admitted := map[string]int{}, map[string]int{}
		for _, l := range sweep {
			label := fmt.Sprintf("%s: records %d, bytes %d, rate %d", phase.family, l.records, l.bytes, l.rate)
			w := sp223New(t, RegistrationResourceLimits{Records: l.records, RetainedBytes: l.bytes, NewRecordsPerEpoch: l.rate})
			tr := w.transition(phase.family, phase.phase, 150, true)
			root, journal := w.root(), w.store.JournalLen()
			verdict := w.records.admitsCreate(tr)
			require.Equal(t, journal, w.store.JournalLen(), "%s: the read-only form writes nothing", label)
			require.Equal(t, root, w.root(), label)
			created := w.records.create(tr)
			require.Equal(t, verdict == nil, created == nil, "%s: read-only %v, creation %v", label, verdict, created)
			dimension := "records"
			if l.bytes != ample.bytes {
				dimension = "bytes"
			} else if l.rate != ample.rate {
				dimension = "rate"
			}
			if created != nil {
				require.Equal(t, created, verdict, label)
				require.ErrorIs(t, verdict, errScopedAdmission, label)
				require.Equal(t, root, w.root(), "%s: the refused creation left nothing (the standalone boundary reverted it)", label)
				refused[dimension]++
				continue
			}
			admitted[dimension]++
			// Created: the same creation again is a repeat, for both forms.
			require.NoError(t, w.records.admitsCreate(tr), label)
			require.NoError(t, w.records.create(tr), label)
		}
		for _, dimension := range []string{"records", "bytes", "rate"} {
			require.NotZero(t, refused[dimension], "%s: a refused %s limit in the sweep", phase.family, dimension)
			require.NotZero(t, admitted[dimension], "%s: an admitted %s limit in the sweep", phase.family, dimension)
		}
	}
}

// The other refusals of Admission, each decided by the read-only form with
// the same error and nothing written: a binding the family's owner does not
// admit; a phase whose creation receipt exists though its record is gone; a
// used entitlement; no retained bytes; and writes the operation makes before
// the creation (prior) that leave no room.
func TestQualSP223ReadOnlyAdmissionRefusesWhatAdmissionRefuses(t *testing.T) {
	w := sp223New(t, sp223Ample())
	// Not admitted by the owner.
	foreign := w.transition(ConvergenceFamilyRoot, "ROOT_FENCE_ACK", 160, false)
	require.ErrorIs(t, w.records.admitsCreate(foreign), errConvergence)
	require.ErrorIs(t, w.records.create(foreign), errConvergence)

	// A single-use entitlement: the first instance is admitted and created;
	// a second instance of the same predecessor is refused by both forms.
	first := w.transition(ConvergenceFamilyContinuation, "continuation", 170, true)
	require.NoError(t, w.records.admitsCreate(first))
	require.NoError(t, w.records.create(first))
	second := first
	second.action = qualA38Hash([]byte("a second instance of the same predecessor"))
	w.admit(second)
	journal := w.store.JournalLen()
	verdict := w.records.admitsCreate(second)
	require.ErrorIs(t, verdict, errConvergence)
	require.Equal(t, journal, w.store.JournalLen())
	require.ErrorIs(t, w.records.create(second), errConvergence)

	// The host's own form, directly: no retained bytes; and prior writes.
	tr := w.transition(ConvergenceFamilyRoot, "ROOT_FENCE_ACK", 180, true)
	binding := w.binding(tr)
	require.ErrorIs(t, w.host.admitsAdmission(binding, 0), errConvergence)
	require.ErrorIs(t, w.host.Admission(binding, 0), errConvergence)
	require.NoError(t, w.host.admitsAdmission(binding, 500))

	// The ONE place where the decision and Admission differ, kept visible: a
	// reservation not larger than the key of its stand-in entry (62 bytes
	// here) cannot be expressed in a list of writes. The decision refuses
	// it; Admission itself would accept it. No caller produces such a size -
	// a phase's progress record is several hundred bytes - and a caller that
	// one day does is told here.
	small := uint64(len(convergenceReservePrefix) + w.host.args.Records.hasher.Size())
	require.Equal(t, uint64(62), small)
	tiny := w.transition(ConvergenceFamilyRoot, "ROOT_FENCE_ACK", 190, true)
	tinyBinding := w.binding(tiny)
	require.ErrorIs(t, w.host.admitsAdmission(tinyBinding, small), errConvergence)
	_, err := w.host.admissionWrites(tinyBinding, small)
	require.ErrorIs(t, err, errConvergence)
	require.NoError(t, w.host.admitsAdmission(tinyBinding, small+1))
	require.NoError(t, w.host.Admission(tinyBinding, small), "Admission accepts the size the decision cannot express")
	// The phase records never ask for it: the reservation of the smallest
	// transition of this world is far larger.
	own, err := w.records.creationWrites(w.transition(ConvergenceFamilyRoot, "ROOT_FENCE_ACK", 200, true))
	require.NoError(t, err)
	reserved := own[len(own)-1]
	require.Greater(t, uint64(len(reserved.key)+len(reserved.value)), 4*small)

	// With exactly the room the creation needs, a prior write of the same
	// operation takes it: refused with the prior write, admitted without.
	for records := uint64(1); records <= 8; records++ {
		tight := sp223New(t, RegistrationResourceLimits{Records: records, RetainedBytes: 1 << 40, NewRecordsPerEpoch: 1 << 20})
		candidate := tight.transition(ConvergenceFamilyRoot, "ROOT_FENCE_ACK", 150, true)
		if tight.records.admitsCreate(candidate) != nil {
			continue
		}
		prior := scopedAdmissionWrite{[]byte(sp223BudgetKey[:len(sp223BudgetKey)-6] + "prior@record"), []byte("a record the operation retains first")}
		before := tight.store.JournalLen()
		require.ErrorIs(t, tight.records.admitsCreate(candidate, prior), errScopedAdmission, "records %d: the first admitted limit has no room for one more record", records)
		require.Equal(t, before, tight.store.JournalLen())
		require.NoError(t, tight.records.create(candidate))
		return
	}
	t.Fatal("no admitted record limit found")
}

// The funding owner's read-only decision (DEFECTS item 37): admitsAccept
// decides what Accept then does. For every limit set of a sweep around the
// boundaries of each of the three limits: the same verdict, nothing written
// by the decision, and a refused acceptance leaves no record. Also: too
// little gas for the fan-out, an effect admitted before, no legs, a class
// without a price - each refused by both with the same error; and a prior
// write of the same operation that takes the last room.
func TestQualSP223ReadOnlyFundingDecisionDecidesWhatAcceptDecides(t *testing.T) {
	type limit struct{ records, bytes, rate uint64 }
	ample := limit{1 << 20, 1 << 40, 1 << 20}
	effect := qualA38Hash([]byte("an effect"))
	build := func(l limit) (*CarrierFunding, *qualNativeStore) {
		store := qualRegistrationStore(t, 0)
		t.Cleanup(func() { _ = store.Close() })
		budget := make([]byte, 32)
		budget[7], budget[15], budget[23] = 1, byte(len(sp223BudgetKey)+32), 10
		qualRecordPut(t, store, []byte(sp223BudgetKey), budget)
		_, err := store.Commit()
		require.NoError(t, err)
		funding, err := NewCarrierFunding(ArgsCarrierFunding{Accounts: store, Marshaller: &marshal.GogoProtoMarshalizer{}, Hasher: blake2b.NewBlake2b(),
			Block: &sp223Block{epoch: 10, hash: qualA38Hash([]byte("block")), header: []byte("header")}, Prices: &sp238ActivationPrices{},
			Limits: RegistrationResourceLimits{Records: l.records, RetainedBytes: l.bytes, NewRecordsPerEpoch: l.rate}, RecordBytes: 4096})
		require.NoError(t, err)
		return funding, store
	}
	var sweep []limit
	for records := uint64(1); records <= 4; records++ {
		sweep = append(sweep, limit{records, ample.bytes, ample.rate})
	}
	for _, bytes := range []uint64{1, 60, 120, 180, 240, 300, 360, 480, 960, 1 << 20} {
		sweep = append(sweep, limit{ample.records, bytes, ample.rate})
	}
	for rate := uint64(1); rate <= 3; rate++ {
		sweep = append(sweep, limit{ample.records, ample.bytes, rate})
	}
	refused, admitted := 0, 0
	for _, l := range sweep {
		label := fmt.Sprintf("records %d, bytes %d, rate %d", l.records, l.bytes, l.rate)
		funding, store := build(l)
		journal := store.JournalLen()
		verdict := funding.admitsAccept(ActivationStateCarrierClass, effect, 3, sp238ActivationTotal)
		require.Equal(t, journal, store.JournalLen(), "%s: the decision writes nothing", label)
		reservation, err := funding.Accept(ActivationStateCarrierClass, effect, 3, sp238ActivationTotal)
		require.Equal(t, verdict == nil, err == nil, "%s: decision %v, acceptance %v", label, verdict, err)
		if err != nil {
			require.Equal(t, verdict, err, label)
			require.Nil(t, reservation, label)
			require.Equal(t, journal, store.JournalLen(), "%s: the refused acceptance wrote nothing", label)
			record, readErr := funding.Read(ActivationStateCarrierClass, effect)
			require.NoError(t, readErr, label)
			require.Nil(t, record, label)
			refused++
			continue
		}
		admitted++
		// Admitted once: the same effect again is refused by both.
		require.ErrorIs(t, funding.admitsAccept(ActivationStateCarrierClass, effect, 3, sp238ActivationTotal), ErrCarrierFunding, label)
		_, err = funding.Accept(ActivationStateCarrierClass, effect, 3, sp238ActivationTotal)
		require.ErrorIs(t, err, ErrCarrierFunding, label)
	}
	require.NotZero(t, refused)
	require.NotZero(t, admitted)

	funding, store := build(ample)
	journal := store.JournalLen()
	for label, attempt := range map[string]struct {
		class     string
		legs      uint32
		available uint64
		want      error
	}{
		"too little gas":          {ActivationStateCarrierClass, 3, 1, ErrCarrierUnderfunded},
		"no legs":                 {ActivationStateCarrierClass, 0, sp238ActivationTotal, ErrCarrierFunding},
		"a class without a price": {BootstrapStateCarrierClass, 3, sp238ActivationTotal, ErrCarrierFunding},
	} {
		verdict := funding.admitsAccept(attempt.class, effect, attempt.legs, attempt.available)
		require.ErrorIs(t, verdict, attempt.want, label)
		_, err := funding.Accept(attempt.class, effect, attempt.legs, attempt.available)
		require.ErrorIs(t, err, attempt.want, label)
		require.Equal(t, journal, store.JournalLen(), label)
	}
	// The record the acceptance will retain is the record it then holds.
	own, err := funding.acceptWrite(ActivationStateCarrierClass, effect, 3)
	require.NoError(t, err)
	_, err = funding.Accept(ActivationStateCarrierClass, effect, 3, sp238ActivationTotal)
	require.NoError(t, err)
	account, err := store.LoadAccount(core.SystemAccountAddress)
	require.NoError(t, err)
	held, _, err := account.(state.UserAccountHandler).RetrieveValue(own.key)
	require.NoError(t, err)
	require.Equal(t, own.value, held)

	// A prior write of the same operation that takes the last room.
	for records := uint64(1); records <= 4; records++ {
		tight, tightStore := build(limit{records, ample.bytes, ample.rate})
		if tight.admitsAccept(ActivationStateCarrierClass, effect, 3, sp238ActivationTotal) != nil {
			continue
		}
		prior := scopedAdmissionWrite{[]byte(sp223BudgetKey[:len(sp223BudgetKey)-6] + "prior@record"), []byte("a record the operation retains first")}
		before := tightStore.JournalLen()
		require.ErrorIs(t, tight.admitsAccept(ActivationStateCarrierClass, effect, 3, sp238ActivationTotal, prior), errScopedAdmission, "records %d", records)
		require.Equal(t, before, tightStore.JournalLen())
		return
	}
	t.Fatal("no admitted record limit found")
}

// One read-only charge for a batch (DEFECTS item 37): an operation that
// creates a phase, completes another and funds a fan-out draws on the same
// three limits. The writes each owner will retain - admissionWrites,
// completionWrite, acceptWrite - put into one admitsRetained decide for the
// whole batch what the separate writes then do, at every record limit from
// too few to enough: refused for the batch exactly when one of the writes,
// made in order, is refused; nothing is written by the decision.
func TestQualSP223OneChargeDecidesABatchOfRetainedWrites(t *testing.T) {
	effect := qualA38Hash([]byte("an effect"))
	refused, admitted := 0, 0
	for records := uint64(1); records <= 10; records++ {
		label := fmt.Sprintf("records %d", records)
		w := sp223New(t, RegistrationResourceLimits{Records: records, RetainedBytes: 1 << 40, NewRecordsPerEpoch: 1 << 20})
		funding, err := NewCarrierFunding(ArgsCarrierFunding{Accounts: w.store, Marshaller: &marshal.GogoProtoMarshalizer{}, Hasher: w.hasher,
			Block: w.block, Prices: &sp238ActivationPrices{}, Limits: w.limits, RecordBytes: 4096})
		require.NoError(t, err)
		created := w.transition(ConvergenceFamilyRoot, "ROOT_FENCE_ACK", 150, true)
		completed := w.transition(ConvergenceFamilyRoot, "ROOT_FENCE_ACK", 160, true)
		var batch []scopedAdmissionWrite
		creation, err := w.records.creationWrites(created)
		require.NoError(t, err, label)
		require.Len(t, creation, 2, "the receipt and the reservation")
		batch = append(batch, creation...)
		completion, err := w.host.completionWrite(w.binding(completed))
		require.NoError(t, err, label)
		batch = append(batch, completion)
		acceptance, err := funding.acceptWrite(ActivationStateCarrierClass, effect, 3)
		require.NoError(t, err, label)
		batch = append(batch, acceptance)
		journal := w.store.JournalLen()
		verdict := w.host.admitsRetained(batch...)
		require.Equal(t, journal, w.store.JournalLen(), label)

		// The writes themselves, in the same order, in one journal.
		var failed error
		if failed = w.records.create(created); failed == nil {
			if _, failed = w.host.Complete(w.binding(completed), qualA38Hash([]byte("commitment"))); failed == nil {
				_, failed = funding.Accept(ActivationStateCarrierClass, effect, 3, sp238ActivationTotal)
			}
		}
		require.Equal(t, verdict == nil, failed == nil, "%s: the batch's decision %v, the writes %v", label, verdict, failed)
		if failed != nil {
			require.ErrorIs(t, verdict, errScopedAdmission, label)
			refused++
		} else {
			admitted++
		}
	}
	require.NotZero(t, refused)
	require.NotZero(t, admitted)
}
