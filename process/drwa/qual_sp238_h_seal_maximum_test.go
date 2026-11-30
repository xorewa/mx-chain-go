package drwa

import (
	"testing"

	"github.com/multiversx/mx-chain-core-go/core"

	"github.com/multiversx/mx-chain-core-go/hashing/blake2b"
	"github.com/multiversx/mx-chain-core-go/marshal"
	vmcommon "github.com/multiversx/mx-chain-vm-common-go"
	"github.com/stretchr/testify/require"
)

// DEFECTS item 76: the LifecycleSeal carrier at the maximum of every input.
// The seal reads the token's lifecycle record, the current-CEB pointer, the
// CEB body and every dependency material on the metachain (source) and on the
// shard (destination); each read costs 100,000 and 50 per byte, so its maximum
// is the CEB with the most references the product activates, with the largest
// materials the chain-global retention admits at that count. The activation
// frames the token, the action, the genesis and the three certificates at the
// record bound (activationRecords.go L83); with the smallest certificates
// (909 bytes, 3 signatures of the minimum roster, Lane S's
// sp238SMinimalCertificates) the genesis is at most 3,128 bytes.

// The package's limits (economics.toml from epoch 2): a transaction's gas.
const sp238MaxGasLimitPerTx = uint64(600000000)

// sp238SealMaximumPrice is the LifecycleSeal price at the maximum. Source,
// Destination (the real setup source) and Completion are the rule's figures at
// the corrected admissible maximum (owner decision entry 133, item 2: "A′,
// using the corrected admissible maximum and confirmed measurements. No
// production price freeze."; it replaces entry 121's Source of 9,942,250);
// Success and Refund 0 (runs cbm_1/cbm_2 and refuse_m2). PROVISIONAL, synthetic
// qualification only (owner decision entry 50, B1); not a production price.
var sp238SealMaximumPrice = CarrierPrice{Source: 13145950, Destination: 14204050, Success: 0, Refund: 0, Completion: 4030200}

// sp238SealMaximumTokens sets, for the rest of the test, the setup world's
// and the activation fixture's token to token, and puts both back when the
// test ends (t.Cleanup): Lane S's setup world activates its CEB on the
// activation fixture (sp238SMeta, qualActivationForPlan), so both are the one
// token. Never call it from a parallel test.
func sp238SealMaximumTokens(t *testing.T, token string) {
	t.Helper()
	savedToken, savedActivation := sp238SToken, qualActivationToken
	t.Cleanup(func() { sp238SToken, qualActivationToken = savedToken, savedActivation })
	sp238SToken, qualActivationToken = token, token
}

// sp238SealGenesisBound is the largest genesis CEB the activation admits with
// the smallest certificates and a 17-character token (Lane S's
// TestQualSP238SSetupPhaseGenesisActivationBound).
const sp238SealGenesisBound = 3128

// sp238SealFilled is c with the CEB body filled (Lane S's bodyFill) up to the
// genesis bound in plan.
func sp238SealFilled(t *testing.T, plan string, c sp238SConfig) sp238SConfig {
	t.Helper()
	c.bodyFill, c.bodyFillByPlan = 0, nil
	for c.bodyFill = 0; ; c.bodyFill++ {
		n := len(sp238SConfigCEB(t, plan, qualContainmentAddress, c).raw)
		if n == sp238SealGenesisBound {
			return c
		}
		require.Less(t, n, sp238SealGenesisBound, "the references alone exceed the genesis bound")
	}
}

// sp238SealMaximumWork is the seal's work in one closure plan.
type sp238SealMaximumWork struct {
	source, destination, completion sp237Work
	references, body, carried       int
}

// sp238SealMaximumMeasure measures the seal over the configured CEB c in plan:
// the source and the completion on Lane S's setup metachain world
// (sp238SSetupMetaWith), the destination on an execution shard holding the
// same CEB (sp238SShard), not the supply origin's, whose seal owner has the
// REAL setup source, as TestQualSP238SSealDestinationWorkWithTheRealSetupSource
// builds it.
func sp238SealMaximumMeasure(t *testing.T, plan string, c sp238SConfig) sp238SealMaximumWork {
	t.Helper()
	w := sp238SSetupMetaWith(c)(t, plan)
	token := w.token()
	qualRecordPut(t, w.meta.store, sp238SLifecycleKey(c.token), sp238SLifecycle(c.token, 1, "SETUP_SEALED"))
	_, err := w.meta.store.Commit()
	require.NoError(t, err)
	meta, unmeter := sp238Metered(w.meta.store)
	defer unmeter()
	output := &vmcommon.VMOutput{}
	var legs []vmcommon.OutputTransfer
	source := meta.measure(t, func() error {
		_, e := w.gate.Replicate(output, token, 1, "SETUP_SEALED", sp238SSealBinding(t, w.ceb), 1<<40)
		legs = sp232Transfers(output)
		return e
	})
	require.Len(t, legs, 3)
	_, err = w.meta.store.Commit()
	require.NoError(t, err)

	// The shard: the token's Active record as the activation leaves it, and
	// the metachain's CEB with every material.
	activated, _, _ := sp238SMeta(t, plan, qualContainmentAddress)
	shardID := (w.ceb.body.supplyOriginShard + 1) % 3
	node := sp238SShard(t, shardID, w.ceb, sp238SActivation(activated))
	sp238SMadeReady(t, node, w.ceb)
	_, err = node.store.Commit()
	require.NoError(t, err)
	meter := &sp237Meter{AccountsAdapter: node.store}
	m, h := &marshal.GogoProtoMarshalizer{}, blake2b.NewBlake2b()
	gate, err := NewLocalDependencyGate(ArgsLocalDependencyGate{Accounts: meter, Marshaller: m, Hasher: h, RecordBytes: 4096})
	require.NoError(t, err)
	require.NoError(t, gate.InstallCEBDecoder())
	seal, err := NewLifecycleSeal(ArgsLifecycleSeal{Accounts: meter, Marshaller: m, Hasher: h, Shard: node.shard, Shards: 3, RecordBytes: 4096,
		Dependencies: gate})
	require.NoError(t, err)
	effects, err := NewOpenEffects(ArgsOpenEffects{Accounts: meter, Marshaller: m, Hasher: h, RecordBytes: 4096})
	require.NoError(t, err)
	setup, err := NewSetupShard(ArgsSetupShard{Accounts: meter, Marshaller: m, Hasher: h, Coordinator: node.coord, RecordBytes: 4096, AmountBytes: 32,
		Dependencies: gate, Effects: effects})
	require.NoError(t, err)
	require.NoError(t, seal.SetSetupReadiness(setup))
	input := sp232Input(t, registryDeltaSystemAddress(node.shard), legs[node.shard], "seal result hash")
	var answer *vmcommon.VMOutput
	destination := meter.measure(t, func() error {
		var e error
		answer, e = seal.Function().ProcessBuiltinFunction(nil, nil, input)
		return e
	})
	require.Equal(t, sp238SLifecycle(c.token, 1, "SETUP_SEALED"), node.value(sp238SLifecycleKey(c.token)), "sealed")
	callback := sp237Callback(node.shard, answer)
	carried := 0
	for _, a := range callback.Arguments {
		carried += len(a)
	}
	callback.GasProvided = 1 << 30
	completion := meta.measure(t, func() error {
		_, _, e := w.gate.Outcome(callback)
		return e
	})
	return sp238SealMaximumWork{source: source, destination: destination, completion: completion,
		references: len(w.ceb.references), body: len(w.ceb.raw), carried: carried}
}

// sp238SealMaximumConfig is the seal's maximising configuration in the
// admissible CEB space agreed with Lane S (Claude A, 30 November 2026), at the
// MEASURED prior records of the product path (DEFECTS 76 (B),
// TestQualSP238PriorRecordsLedger: 43 records, 17,331 bytes at F = 8):
//   - the genesis at its activation bound, 3,128 bytes (the smallest
//     certificates, a 17-character token), filled to it;
//   - Lane S's minimal form: every free CEB field at one byte, one-byte kinds;
//   - 53 extra references (58 in all): the package's 100 records less the
//     ledger's 43 leave 57, for the driver's materials and its funding record;
//     59 references are refused at every size (runs ledger_front2_*,
//     ledger_front3_f8);
//   - every driver material 870 bytes, the largest the retention admits at 58
//     references with the ledger's bytes and F = 8 (871 refused; at F = 23 the
//     ledger's 255 more bytes allow 865); one epoch or separate epochs give
//     the same frontier (NewRecordsPerEpoch does not bind);
//   - the two authority sets' materials at their smallest valid bodies, 328
//     bytes (the Program Administration set, role 32) and 297 (one-byte role),
//     the bodies the BootstrapState replication retains (ledger stage 7).
//
// Each entry is largest there: along the frontier fewer references with
// larger materials price lower (run seal_ledger_2: 55 references at 924 give
// Destination 13,916,650; 57 at 887 give 14,107,300). The family does not
// enter the seal's work; it enters only the budget, where F = 8 leaves the
// most room.
var sp238SealMaximumConfig = sp238SConfig{token: "ABCDEFGHIJ-abcdef", family: core.DynamicSFT, minimal: true, extraRefs: 53, materialBytes: 870,
	authorityMaterialBytes: [2]int{328, 297}}

// DEFECTS item 76: the LifecycleSeal carrier at the maximum of every input,
// measured in Lane S's setup world, whose shard applies the seal with the REAL
// setup source. Supersedes afadc94451's figures at 53 references (Source
// 12,797,350, Destination 13,846,600), 2675a71222's (13,722,700,
// 14,780,800) and 8a260005a9's (13,632,500, 14,690,600): the last two rested
// on prior records the fixture worlds planted without charging (25 records,
// 11,417 bytes against the product path's 43 and 17,331).
//
// PROVISIONAL and synthetic; no production price freeze (owner decision
// entry 133, item 2).
func TestQualSP238SealCarrierAtTheMaximum(t *testing.T) {
	sp238SealMaximumTokens(t, sp238SealMaximumConfig.token)
	require.Len(t, sp238SealMaximumConfig.token, 17, "the longest token")
	burnConfig := sp238SealFilled(t, "burn-and-retire", sp238SealMaximumConfig)
	preserveConfig := sp238SealFilled(t, "preserve-and-close", sp238SealMaximumConfig)
	require.Equal(t, 119, burnConfig.bodyFill)
	require.Equal(t, 116, preserveConfig.bodyFill)
	burn := sp238SealMaximumMeasure(t, "burn-and-retire", burnConfig)
	preserve := sp238SealMaximumMeasure(t, "preserve-and-close", preserveConfig)
	for _, w := range []sp238SealMaximumWork{burn, preserve} {
		require.Equal(t, 58, w.references, "the CEB's five references and the 53 extra")
		require.Equal(t, sp238SealGenesisBound, w.body, "the genesis at its activation bound")
	}

	require.Equal(t, sp237Work{Loads: 63, Saves: 1, Reads: 68, ReadBytes: 52739, Writes: 2, WrittenBytes: 319}, burn.source, "burn-and-retire source")
	require.Equal(t, sp237Work{Loads: 63, Saves: 1, Reads: 68, ReadBytes: 52739, Writes: 2, WrittenBytes: 319}, preserve.source, "preserve-and-close source")
	require.Equal(t, sp237Work{Loads: 65, Saves: 2, Reads: 71, ReadBytes: 55901, Writes: 4, WrittenBytes: 355}, burn.destination, "burn-and-retire destination")
	require.Equal(t, sp237Work{Loads: 65, Saves: 2, Reads: 71, ReadBytes: 55981, Writes: 4, WrittenBytes: 355}, preserve.destination, "preserve-and-close destination")
	for _, w := range []sp238SealMaximumWork{burn, preserve} {
		require.Equal(t, sp237Work{Loads: 1, Saves: 1, Reads: 3, ReadBytes: 424, Writes: 2, WrittenBytes: 319}, w.completion, "completion")
		require.Equal(t, 55, w.carried, "the success carrier")
	}

	// The class's entries are the larger plan's.
	source := max(sp238CarrierPriced(burn.source), sp238CarrierPriced(preserve.source))
	destination := max(sp238CarrierPriced(burn.destination), sp238CarrierPriced(preserve.destination))
	completion := max(sp238CarrierPriced(burn.completion), sp238CarrierPriced(preserve.completion))
	require.EqualValues(t, 13145950, source, "the rule's Source at the maximum")
	require.EqualValues(t, 14204050, destination, "Destination, the real setup source")
	require.EqualValues(t, 4030200, completion)
	require.Equal(t, CarrierPrice{Source: source, Destination: destination, Success: 0, Refund: 0, Completion: completion}, sp238SealMaximumPrice)
	legGas, err := carrierLegGas(sp238SealMaximumPrice)
	require.NoError(t, err)
	require.EqualValues(t, 18234250, legGas, "Destination + Completion")
	require.EqualValues(t, 132500, sp238CarrierAnswer(preserve.carried), "the success carrier's price by the rule, never spent (runs cbm_1/cbm_2)")

	// The open's total: the seal's source and its three legs, against the
	// package's MaxGasLimitPerTx.
	total := sp279Total(sp238SealMaximumPrice, 3)
	require.EqualValues(t, 67848700, total)
	require.Less(t, total, sp238MaxGasLimitPerTx, "the seal's open fits one transaction")
	t.Logf("SP2-37_PRICE provisional LifecycleSeal at the maximum %+v; leg %d; open total %d of MaxGasLimitPerTx %d",
		sp238SealMaximumPrice, legGas, total, sp238MaxGasLimitPerTx)
}
