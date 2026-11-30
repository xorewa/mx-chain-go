package drwa

import (
	"testing"

	"github.com/multiversx/mx-chain-core-go/core"
	"github.com/multiversx/mx-chain-core-go/marshal"
	vmcommon "github.com/multiversx/mx-chain-vm-common-go"
	"github.com/stretchr/testify/require"
)

// sp238AdminMeter counts the store operations of a test store's owners for a
// while: the store's adapter is replaced by the counting one and put back.
func sp238AdminMeter(store *qualNativeStore) (*sp238Meter, func()) {
	original := store.AccountsAdapter
	meter := &sp238Meter{AccountsAdapter: original}
	store.AccountsAdapter = meter
	return meter, func() { store.AccountsAdapter = original }
}

// The work of the AdminEffect carrier class for the two readiness effects of
// a registration, measured in B1's form (owner decisions 50 B1 and 59-A:
// provisional values for synthetic qualification only, by the one
// upstream-derived rule, from the owning lane's own test runs). World: three
// execution shards; one registered SFT token whose member every shard
// acknowledged; record bound 4,096 bytes; the SP2-32/33 test world's stores
// and its fixture binding source on the shards. The numbers are logged; the
// test asserts only what must hold of them (work was done, a repeat writes
// nothing), so that it measures and does not pin a price.
func TestQualSP238AdminEffectCarrierWorkMeasured(t *testing.T) {
	w := sp238DriversNew(t)
	token := []byte(sp232Token)
	w.acknowledgeMember(0, 1, 2)
	ample := uint64(1 << 20)

	// Source: the readiness driver opens both effects (the type effect and
	// the burn-normalisation effect), three legs each, with the readiness
	// record and both funding reservations.
	meta, restore := sp238AdminMeter(w.meta.store)
	var legs []vmcommon.OutputTransfer
	source := meta.measure(t, func() error {
		output, _, err := w.drivers.Drive(sp238Call(RegistrationReadinessFunctionName, token), ample)
		if err == nil {
			legs = sp232Transfers(output)
		}
		return err
	})
	restore()
	require.Len(t, legs, 6)
	require.NotZero(t, source.Writes)
	t.Logf("SP2-38_WORK admin source, both effects with six legs: %+v", source)
	t.Logf("SP2-38_WORK admin leg data bytes: type %d, burn-normalisation %d", len(legs[0].Data), len(legs[3].Data))
	ids, err := w.readiness.Effects(token)
	require.NoError(t, err)
	require.Len(t, ids, 2)

	// Destination: one shard applies the type leg, then the burn leg.
	shard, restoreShard := sp238AdminMeter(w.shards[0].store)
	typeLeg := shard.measure(t, func() error { w.apply(0, legs[0]); return nil })
	burnLeg := shard.measure(t, func() error { w.apply(0, legs[3]); return nil })
	restoreShard()
	require.NotZero(t, typeLeg.Writes)
	require.NotZero(t, burnLeg.Writes)
	t.Logf("SP2-38_WORK admin destination, the type leg on one shard: %+v", typeLeg)
	t.Logf("SP2-38_WORK admin destination, the burn-normalisation leg on one shard: %+v", burnLeg)
	w.apply(1, legs[1])
	w.apply(2, legs[2])

	// Completion: the metachain takes the evidence of one applied leg — a
	// first leg of the type effect, then its last, which closes the effect.
	present := func(effect int, id uint32) sp238Work {
		evidence := w.evidence(w.shards[id], ids[effect], id)
		counter, undo := sp238AdminMeter(w.meta.store)
		defer undo()
		return counter.measure(t, func() error {
			_, _, e := w.drivers.Drive(sp238Call(AdminEffectAcknowledgeFunctionName, ids[effect], sp238Index(id), evidence), ample)
			return e
		})
	}
	first := present(0, 0)
	second := present(0, 1)
	last := present(0, 2)
	require.NotZero(t, first.Writes)
	t.Logf("SP2-38_WORK admin completion, the first leg's evidence: %+v", first)
	t.Logf("SP2-38_WORK admin completion, the second leg's evidence: %+v", second)
	t.Logf("SP2-38_WORK admin completion, the last leg's evidence (the effect closes): %+v", last)
	t.Logf("SP2-38_WORK admin evidence bytes of one leg: %d", len(w.evidence(w.shards[0], ids[0], 0)))
}

// The product binding source's own work per readiness leg on a shard, which
// the measurement above does not contain (its shards ask the fixture
// source). Measured in the same form: the store operations of one
// VerifyAdminEffect for the type leg and for the burn-normalisation leg of a
// registered token whose member the shard holds. Logged, not pinned as a
// price; a verification writes nothing.
func TestQualSP238RegistrationBindingSourceWorkMeasured(t *testing.T) {
	w := sp238DriversNew(t)
	w.acknowledgeMember(0, 1, 2)
	s := w.shards[0]
	meter := &sp238Meter{AccountsAdapter: s.store}
	source, err := NewRegistrationBindingSource(meter, &marshal.GogoProtoMarshalizer{}, s.f.reader.accounts.args.Hasher, 4096)
	require.NoError(t, err)
	token, family := []byte(sp232Token), []byte(core.SemiFungibleESDT)
	typeLeg := AdminEffect{Operation: "DRWAApplyTokenAdmin", Binding: "PREPARED_CEB", Epoch: 1, TokenID: token, TokenType: family,
		Function: core.ESDTSetTokenType, Arguments: [][]byte{token, family}, Target: core.SystemAccountAddress}
	burnLeg := AdminEffect{Operation: "DRWAApplyTokenAdmin", Binding: "PREPARED_CEB", Epoch: 1, TokenID: token, TokenType: family,
		Function: vmcommon.BuiltInFunctionESDTUnSetBurnRoleForAll, Arguments: [][]byte{token}, Target: core.SystemAccountAddress}
	typeWork := meter.measure(t, func() error { return source.VerifyAdminEffect(typeLeg) })
	burnWork := meter.measure(t, func() error { return source.VerifyAdminEffect(burnLeg) })
	t.Logf("SP2-38_WORK binding source, the type leg: %+v", typeWork)
	t.Logf("SP2-38_WORK binding source, the burn-normalisation leg: %+v", burnWork)
	for _, work := range []sp238Work{typeWork, burnWork} {
		require.NotZero(t, work.Reads)
		require.Zero(t, work.Writes, "a verification writes nothing")
		require.Zero(t, work.Saves)
	}
}

// THE ADMINEFFECT CARRIER'S PROVISIONAL PRICE, for the start-up package's
// [DRWACarrierCost] section - PROVISIONAL and SYNTHETIC (owner decision
// entry 50, B1: "provisional constants now, measured by the owning lane from
// its own test runs and recorded with the measurement, replaced by measured
// values before any freeze"). The rule is Lane H's, as recorded in
// TestQualSP237LifecycleSealCarrierWorkMeasured (qual_sp237_h_work_measure_test.go):
// each store operation at the entries upstream's gasScheduleV9 already has
// for that kind of work - a write at BuiltInCost.SaveKeyValue, a written
// byte at PersistPerByte plus StorePerByte, a read at one trie node, a read
// byte at DataCopyPerByte.
//
// Measured on the SP2-32/33 drivers world (three execution shards, one
// registered SFT token whose member every shard acknowledged, the readiness's
// two effects of three legs each):
//   - Source: the readiness driver's opening of both effects, divided over
//     the two effects it opens (one AdminEffect is one effect).
//   - Destination: the larger of the two legs on one shard, plus the product
//     binding source's verification of that leg (the world's shards ask a
//     fixture source).
//   - Completion: the larger of an effect's acknowledgements on the
//     metachain (a first leg's, or the last, which closes the effect).
//   - Success (corrected by DEFECTS 67; e2101358be had it zero on the WRONG
//     claim that the class has no answer carrier): a leg is a native
//     asynchronous call, so the shard's answer returns as the native callback,
//     which the metachain's reader takes (AdminEffects.Answer: it writes
//     nothing and uses exactly Success). Priced by Lane H's rule for an answer
//     carrier - the economics' MinGasLimit and GasPerDataByte for each byte it
//     carries, the return code and the answer's return data, as every class
//     counts them (Claude A, on Lane H's run bytes_m1: V2 charges no gas per
//     data byte on a result) - plus the reader's work at the store rule above
//     (Claude A's ruling (a)); the larger of the two effects' answers.
//   - Refund: ZERO (DEFECTS 72/73; runs q2m-113517 and Lane H's refuse_m2): a
//     refused leg consumes its whole gas at the shard, and its callback
//     reaches the metachain with no gas and no DRWA reader; a non-zero Refund
//     only over-reserves. A zero is accepted: the schedule reader takes a
//     present zero as a price (carrierPricing.go, CarrierPrice), the leg's
//     reservation has no zero check (outcomeGasReservation.go), the funding
//     refuses only a total of zero (carrierFunding.go carrierReserve); only
//     Destination may not be zero (adminCarrier.go, the envelope's work
//     limit).
//   - The redrive of one unacknowledged leg is measured and recorded; it is
//     not a price field.
//
// The five values are pinned: a change of them is a change of the work. A
// readiness is then OPENED under exactly this price, through the funding
// owner, to show the price - its zero Refund included - is one the product
// accepts, and each leg is reserved Destination + Success (DEFECTS 78). No
// product price is set by this test.
func TestQualSP238AdminEffectCarrierProvisionalPrice(t *testing.T) {
	w := sp238DriversNew(t)
	token := []byte(sp232Token)
	w.acknowledgeMember(0, 1, 2)
	ample := uint64(1 << 20)

	meta, restore := sp238AdminMeter(w.meta.store)
	var legs []vmcommon.OutputTransfer
	opening := meta.measure(t, func() error {
		output, _, err := w.drivers.Drive(sp238Call(RegistrationReadinessFunctionName, token), ample)
		if err == nil {
			legs = sp232Transfers(output)
		}
		return err
	})
	restore()
	require.Len(t, legs, 6)
	ids, err := w.readiness.Effects(token)
	require.NoError(t, err)
	require.Len(t, ids, 2)

	// The redrive of one unacknowledged leg (the type effect's leg to shard 0).
	counter, undo := sp238AdminMeter(w.meta.store)
	redrive := counter.measure(t, func() error {
		_, _, e := w.drivers.Drive(sp238Call(AdminEffectRedriveFunctionName, ids[0], sp238Index(0)), ample)
		return e
	})
	undo()

	// The two legs on shard 0, as w.apply applies them, keeping each answer.
	var typeAnswer, burnAnswer *vmcommon.VMOutput
	applied := func(leg vmcommon.OutputTransfer, answer **vmcommon.VMOutput) func() error {
		return func() error {
			out, e := w.shards[0].deliver(leg)
			if e != nil {
				return e
			}
			*answer = out
			w.shards[0].settle()
			return nil
		}
	}
	shard, restoreShard := sp238AdminMeter(w.shards[0].store)
	typeLeg := shard.measure(t, applied(legs[0], &typeAnswer))
	burnLeg := shard.measure(t, applied(legs[3], &burnAnswer))
	restoreShard()
	w.apply(1, legs[1])
	w.apply(2, legs[2])

	// Success (DEFECTS 67): the answer carrier - what the native callback
	// carries, the return code and the answer's return data - and the
	// metachain reader's work on it (AdminEffects.Answer: it reads and writes
	// nothing), for each effect's answer; the larger.
	answered := func(output *vmcommon.VMOutput) (int, sp238Work) {
		callback := sp238EAnswer(0, output.GasRemaining, output.ReturnData...)
		carried := 0
		for _, argument := range callback.Arguments {
			carried += len(argument)
		}
		c, done := sp238AdminMeter(w.meta.store)
		defer done()
		return carried, c.measure(t, func() error { _, e := w.effects.Answer(callback); return e })
	}
	typeCarried, typeRead := answered(typeAnswer)
	burnCarried, burnRead := answered(burnAnswer)

	s := w.shards[0]
	bindingMeter := &sp238Meter{AccountsAdapter: s.store}
	binding, err := NewRegistrationBindingSource(bindingMeter, &marshal.GogoProtoMarshalizer{}, s.f.reader.accounts.args.Hasher, 4096)
	require.NoError(t, err)
	family := []byte(core.SemiFungibleESDT)
	verify := func(function string, arguments [][]byte) sp238Work {
		return bindingMeter.measure(t, func() error {
			return binding.VerifyAdminEffect(AdminEffect{Operation: "DRWAApplyTokenAdmin", Binding: "PREPARED_CEB", Epoch: 1, TokenID: token,
				TokenType: family, Function: function, Arguments: arguments, Target: core.SystemAccountAddress})
		})
	}
	typeBinding := verify(core.ESDTSetTokenType, [][]byte{token, family})
	burnBinding := verify(vmcommon.BuiltInFunctionESDTUnSetBurnRoleForAll, [][]byte{token})

	present := func(id uint32) sp238Work {
		evidence := w.evidence(w.shards[id], ids[0], id)
		c, done := sp238AdminMeter(w.meta.store)
		defer done()
		return c.measure(t, func() error {
			_, _, e := w.drivers.Drive(sp238Call(AdminEffectAcknowledgeFunctionName, ids[0], sp238Index(id), evidence), ample)
			return e
		})
	}
	first, second, last := present(0), present(1), present(2)

	const (
		saveKeyValue, persistPerByte, storePerByte = 100000, 1000, 10000
		trieLoadPerNode, dataCopyPerByte           = 100000, 50
	)
	priced := func(w sp238Work) uint64 {
		return uint64(w.Writes)*saveKeyValue + uint64(w.WrittenBytes)*(persistPerByte+storePerByte) +
			uint64(w.Reads)*trieLoadPerNode + uint64(w.ReadBytes)*dataCopyPerByte
	}
	larger := func(a, b uint64) uint64 {
		if a > b {
			return a
		}
		return b
	}
	const minGasLimit, gasPerDataByte = 50000, 1500
	answer := func(carried int, read sp238Work) uint64 {
		return minGasLimit + gasPerDataByte*uint64(carried) + priced(read)
	}
	destination := larger(priced(typeLeg)+priced(typeBinding), priced(burnLeg)+priced(burnBinding))
	success := larger(answer(typeCarried, typeRead), answer(burnCarried, burnRead))
	completion := larger(larger(priced(first), priced(second)), priced(last))
	proposed := CarrierPrice{Source: priced(opening) / 2, Destination: destination, Success: success, Refund: 0, Completion: completion}
	t.Logf("SP2-38_ADMIN_WORK answer: type carried %d bytes, read %+v; burn carried %d bytes, read %+v; success %d",
		typeCarried, typeRead, burnCarried, burnRead, success)

	t.Logf("SP2-38_ADMIN_WORK opening both effects %+v", opening)
	t.Logf("SP2-38_ADMIN_WORK destination type leg %+v + binding source %+v", typeLeg, typeBinding)
	t.Logf("SP2-38_ADMIN_WORK destination burn leg %+v + binding source %+v", burnLeg, burnBinding)
	t.Logf("SP2-38_ADMIN_WORK completion first %+v second %+v last %+v", first, second, last)
	t.Logf("SP2-38_ADMIN_WORK redrive of one leg %+v (priced %d; not a price field)", redrive, priced(redrive))
	t.Logf("SP2-38_ADMIN_PRICE provisional AdminEffect %+v", proposed)
	t.Logf("SP2-38_ADMIN_PRICE [DRWACarrierCost] AdminEffectSource = %d, AdminEffectDestination = %d, AdminEffectSuccess = %d, AdminEffectRefund = 0, AdminEffectCompletion = %d",
		proposed.Source, proposed.Destination, proposed.Success, proposed.Completion)

	// PINNED, measured on this tree (B1_ADMIN_EFFECT_PRICES.md had, before
	// the budget's second record and the standing record, a source of
	// 23 reads and 366 read bytes - 33,611,650 for one effect; now 28 reads
	// and 446 bytes: 33,863,650). PROVISIONAL and SYNTHETIC; not a
	// production price.
	// Success, PROVISIONAL, run rp0-113059: the answer carries 80 bytes (the
	// return code 1, the carrier's name 15, the effect id 32, the leg id 32);
	// the reader's larger work, the type effect's, is 3 reads and 1,267 read
	// bytes - 50,000 + 1,500 x 80 + 3 x 100,000 + 1,267 x 50 = 533,350.
	require.Equal(t, 80, typeCarried, "the answer's bytes")
	require.Equal(t, 80, burnCarried)
	require.Equal(t, sp238Work{Loads: 2, Reads: 3, ReadBytes: 1267}, typeRead, "the reader of the type effect's answer: reads only")
	require.Equal(t, sp238Work{Loads: 2, Reads: 3, ReadBytes: 1248}, burnRead, "the reader of the burn effect's answer: reads only")
	require.Equal(t, CarrierPrice{Source: 33863650, Destination: 8818550, Success: 533350, Refund: 0, Completion: 10675750}, proposed)
	require.NotZero(t, proposed.Destination, "the envelope refuses a zero work limit")
	legGas, err := carrierLegGas(carrierLegPrice(AdminEffectCarrierClass, proposed))
	require.NoError(t, err)
	require.Equal(t, proposed.Destination+proposed.Success, legGas,
		"a leg is reserved its destination work and its answer; no refund, and no completion (DEFECTS 78: the Acknowledge pays it)")
	_, _, _, err = carrierReserve(^uint64(0), proposed.Source, 3, proposed)
	require.NoError(t, err, "the funding's reservation accepts the price")

	// Opened under exactly this price.
	fresh := sp238DriversNew(t)
	fresh.acknowledgeMember(0, 1, 2)
	fresh.prices.price = proposed
	// Two effects of three legs each at this price need about 185 million:
	// the call is given 1<<30.
	output, _, err := fresh.drivers.Drive(sp238Call(RegistrationReadinessFunctionName, token), 1<<30)
	require.NoError(t, err, "the readiness opens under the provisional price")
	require.Len(t, sp232Transfers(output), 6)
	freshIDs, err := fresh.readiness.Effects(token)
	require.NoError(t, err)
	for _, id := range freshIDs {
		funded := fresh.fundingState(id)
		require.NotNil(t, funded)
		require.Equal(t, proposed, funded.Price, "the funding retained this price")
	}
	for _, leg := range sp232Transfers(output) {
		require.Equal(t, legGas, leg.GasLimit, "each leg opened under the price carries exactly that gas")
	}
}
