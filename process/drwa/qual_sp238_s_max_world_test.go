package drwa

import (
	"bytes"
	"fmt"
	"testing"

	"github.com/multiversx/mx-chain-core-go/core"
	"github.com/stretchr/testify/require"

	"github.com/multiversx/mx-chain-go/sharding"
)

// DEFECTS 76, SetupPhase: the setup world with its variable-length inputs
// chosen. The setup world's metachain is planted (sp223New, the CEB through
// the gate, the lifecycle record) and its shards take the token from the CEB
// (w.token()), so a configured CEB is all a configured world needs.
//
// The inputs of the class's work, as measured (FINDING_QUADRATIC_READS.md of
// evidence/setup_phase_max_inputs_s_20261130, section 6): the token, the
// CEB's references and their materials, the CEB body's other bytes, the
// family (a four-byte number; a nonce family adds the supply record's root),
// the closure plan (both measured). The network domain and the family's name
// enter no record of the class.
type sp238SConfig struct {
	token string
	// family is the CEB's token type; 0 is Fungible.
	family core.ESDTType
	// extraRefs dependencies are added to the world's five references, each
	// of the smallest reference form.
	extraRefs int
	// materialBytes, when set, is the size of EVERY reference's material.
	materialBytes int
	// bodyFill bytes are put in the CEB's commitments field; bodyFillByPlan,
	// when set, gives them per CEB plan instead.
	bodyFill       int
	bodyFillByPlan map[string]int
}

// sp238SConfigMaterial is the material of a reference of kind: distinct per
// kind, of the configured size.
func sp238SConfigMaterial(kind []byte, size int) []byte {
	material := bytes.Repeat([]byte{0x5a}, size)
	copy(material, kind)
	return material
}

// sp238SConfigCEB is the world's genesis CEB with the configuration's inputs.
func sp238SConfigCEB(t *testing.T, plan string, origin []byte, c sp238SConfig) *sp238CEB {
	t.Helper()
	coord, err := sharding.NewMultiShardCoordinator(3, core.MetachainShardId)
	require.NoError(t, err)
	family := c.family
	if family == 0 {
		family = core.Fungible
	}
	ceb := sp238NewCEB(t, c.token, 1, plan, func(b *cebBody) {
		b.tokenType = uint32(family)
		b.supplyOrigin, b.supplyOriginShard = bytes.Clone(origin), coord.ComputeId(origin)
		for i := 0; i < c.extraRefs; i++ {
			name := fmt.Sprintf("%03d", i)
			b.dependencies = append(b.dependencies, LocalDependencyReference{[]byte(name), []byte{1}, []byte{1},
				sp226Hash([]byte("synthetic material of " + name))})
		}
		if c.bodyFill > 0 {
			b.commitments = bytes.Repeat([]byte{0x33}, c.bodyFill)
		}
		if c.materialBytes > 0 {
			for i := range b.authorities {
				b.authorities[i].hash = sp226Hash(sp238SConfigMaterial(b.authorities[i].reference().Kind, c.materialBytes))
			}
			b.manifest.Hash = sp226Hash(sp238SConfigMaterial(b.manifest.Kind, c.materialBytes))
			for i := range b.dependencies {
				b.dependencies[i].Hash = sp226Hash(sp238SConfigMaterial(b.dependencies[i].Kind, c.materialBytes))
			}
		}
	})
	if c.materialBytes > 0 {
		for i, r := range ceb.references {
			ceb.materials[i] = sp238SConfigMaterial(r.Kind, c.materialBytes)
		}
	}
	return ceb
}

// sp238SSetupMetaWith builds the setup world of sp238SSetupMetaNew over the
// configuration's CEB.
func sp238SSetupMetaWith(c sp238SConfig) func(*testing.T, string) *sp238SSetupMeta {
	return func(t *testing.T, plan string) *sp238SSetupMeta {
		t.Helper()
		if c.bodyFillByPlan != nil {
			c.bodyFill = c.bodyFillByPlan[plan]
		}
		w := &sp238SSetupMeta{t: t, meta: sp223New(t, sp223Ample()), ceb: sp238SConfigCEB(t, plan, qualContainmentAddress, c)}
		store := w.meta.store
		gate := sp238Gate(t, store)
		w.ceb.install(t, gate, -1)
		qualRecordPut(t, store, sp238SLifecycleKey(c.token), sp238SLifecycle(c.token, 1, "SETUP"))
		_, err := store.Commit()
		require.NoError(t, err)
		w.build(gate, store)
		return w
	}
}

// The configured world reproduces the world's own measurement when it is
// configured as the world is: the configuration adds nothing of its own.
func TestQualSP238SConfiguredSetupWorldIsTheWorld(t *testing.T) {
	plain, plainRefusal := sp238SMeasureSetupPhase(t, sp238SSetupMetaNew)
	configured, configuredRefusal := sp238SMeasureSetupPhase(t, sp238SSetupMetaWith(sp238SConfig{token: sp238SToken}))
	require.Equal(t, plainRefusal, configuredRefusal)
	for plan, phases := range plain {
		for phase, work := range phases {
			require.Equal(t, *work, *configured[plan][phase], "%s %s", plan, phase)
		}
	}
}

// sp238SPricedEntries prices a measurement by Lane H's rule as the class's
// price takes it: Source the largest source or redrive, Destination the
// largest destination of any shard, Completion the largest completion, over
// both plans and both phases.
func sp238SPricedEntries(measured map[string]map[string]*sp238SPhaseWork) (source, destination, completion uint64, carried int) {
	for _, phases := range measured {
		for _, work := range phases {
			source = max(source, sp238CarrierPriced(work.Source), sp238CarrierPriced(work.Redrive))
			for id := range work.Destination {
				destination = max(destination, sp238CarrierPriced(work.Destination[id]))
			}
			completion = max(completion, sp238CarrierPriced(work.Completion))
			carried = max(carried, work.Carried)
		}
	}
	return source, destination, completion, carried
}

// DEFECTS 76, per field: each variable-length input of the class changed
// alone from the world (R = 5 references, materials of 28 to 44 bytes, a
// body of about 690 bytes, a 12-character token, a fungible token), priced by
// Lane H's rule, on the tree with DEFECTS 77's single reads and DEFECTS 80's
// leg. Every entry rises with every input: there is no trade-off between
// entries.
func TestQualSP238SSetupPhaseWorkSlopesPerInput(t *testing.T) {
	type delta struct{ source, destination, completion int64 }
	base := sp238SConfig{token: sp238SToken}
	priced := func(c sp238SConfig) delta {
		measured, _ := sp238SMeasureSetupPhase(t, sp238SSetupMetaWith(c))
		s, d, c2, _ := sp238SPricedEntries(measured)
		return delta{int64(s), int64(d), int64(c2)}
	}
	minus := func(a, b delta) delta {
		return delta{a.source - b.source, a.destination - b.destination, a.completion - b.completion}
	}
	at := priced(base)
	require.Equal(t, delta{18530750, 14714550, 5202300}, at, "the world, as TestQualSP238SSetupPhaseCarrierPriceMeasured pins it")
	one, two := base, base
	one.extraRefs, two.extraRefs = 1, 2
	require.Equal(t, delta{310950, 419400, 103650}, minus(priced(one), at), "one reference more (its material 25 bytes)")
	require.Equal(t, delta{310800, 419100, 103600}, minus(priced(two), priced(one)), "the next: linear")
	m1, m2 := base, base
	m1.materialBytes, m2.materialBytes = 1000, 2000
	require.Equal(t, delta{750000, 1000000, 250000}, minus(priced(m2), priced(m1)),
		"every material +1,000 bytes (five materials): per byte of one material Source 150, Destination 200, Completion 50")
	body := base
	body.bodyFill = 1000
	require.Equal(t, delta{150150, 300300, 50050}, minus(priced(body), at), "the body +1,001 bytes: per byte Source 150, Destination 300, Completion 50")
	token := base
	token.token = "ABCDEFGHIJ-abcdef"
	require.Equal(t, delta{166500, 390250, 1000}, minus(priced(token), at), "the token 12 -> 17 characters")
	for _, family := range []core.ESDTType{core.NonFungibleV2, core.DynamicSFT} {
		nonce := base
		nonce.family = family
		require.Equal(t, delta{0, 356800, 0}, minus(priced(nonce), at), "a nonce family (%d): the supply record's root", family)
	}
}

// DEFECTS 76, the maximum: every entry at its own maximum over the admissible
// joint configurations. By the slopes above every entry rises with every
// input, and a reference (with its own material of up to the record bound)
// adds far more than the CEB body bytes it takes; so ONE configuration
// maximises Source, Destination and Completion alike:
//   - the CEB body at the record bound, 4,096 bytes (genesisCEB.go decodeCEB):
//     as many references of the smallest form as it holds, 72 beyond the
//     world's 5 (R = 77), and the bytes left in the commitments field (20 for
//     burn-and-retire, 17 for preserve-and-close);
//   - every material at the record bound, 4,096 bytes (localDependencyGate.go
//     install);
//   - the token at 17 characters (ticker 10, "-", 6);
//   - a nonce family (the supply record's root);
//   - both plans, both phases, every shard measured; each entry the largest.
//
// The network domain and the family's name enter no record of the class.
// Priced by Lane H's rule; Success and Refund 0 (DEFECTS 80, 72/73). An open
// on three shards carries Source + 3 x (Destination + Completion), below the
// per-transaction limit of this tree's economics from epoch 1,
// MaxGasLimitPerTx 600,000,000 (cmd/node/config/economics.toml).
// PROVISIONAL and SYNTHETIC (owner decision entry 50, B1; entry 59-A).
func TestQualSP238SSetupPhaseCarrierPriceAtTheMaximum(t *testing.T) {
	c := sp238SConfig{token: "ABCDEFGHIJ-abcdef", family: core.DynamicSFT, extraRefs: 72, materialBytes: 4096,
		bodyFillByPlan: map[string]int{"burn-and-retire": 20, "preserve-and-close": 17}}
	for _, plan := range []string{"burn-and-retire", "preserve-and-close"} {
		ceb := sp238SConfigCEB(t, plan, qualContainmentAddress, sp238SConfig{token: c.token, family: c.family, extraRefs: c.extraRefs,
			materialBytes: c.materialBytes, bodyFill: c.bodyFillByPlan[plan]})
		require.Len(t, ceb.references, 77, "%s: R = 77", plan)
		require.LessOrEqual(t, len(ceb.raw), 4096, plan)
		_, err := encodeCEB(sp238CEBCodec(t), func() *cebBody {
			b := sp238SConfigCEB(t, plan, qualContainmentAddress, sp238SConfig{token: c.token, family: c.family, extraRefs: c.extraRefs}).body
			b.dependencies = append(b.dependencies, LocalDependencyReference{[]byte("zzz"), []byte{1}, []byte{1}, sp226Hash([]byte("zzz"))})
			sp238SortCEB(b)
			return b
		}())
		require.Error(t, err, "%s: one reference more does not fit the record bound", plan)
		for _, material := range ceb.materials {
			require.Len(t, material, 4096)
		}
	}
	measured, longest := sp238SMeasureSetupPhase(t, sp238SSetupMetaWith(c))
	source, destination, completion, carried := sp238SPricedEntries(measured)
	require.Equal(t, 57, carried, "the longest success callback: 5 bytes of token more")
	require.Equal(t, 77, longest, "the longest refusal text measured")
	proposed := CarrierPrice{Source: source, Destination: destination, Success: 0, Refund: 0, Completion: completion}
	require.Equal(t, CarrierPrice{Source: 88089050, Destination: 108324200, Success: 0, Refund: 0, Completion: 28333900}, proposed)
	leg, err := carrierLegGas(proposed)
	require.NoError(t, err)
	require.EqualValues(t, 136658100, leg, "Destination + Completion")
	open := proposed.Source + 3*leg
	require.EqualValues(t, 498063350, open, "an open on three shards")
	require.Less(t, open, uint64(600000000), "below MaxGasLimitPerTx from epoch 1")
	t.Logf("SP2-38_S_PRICE_MAX provisional SetupPhase %+v leg=%d open=%d", proposed, leg, open)
}
