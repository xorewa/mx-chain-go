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
