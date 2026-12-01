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
	// materialBytes, when set, is the size of EVERY reference's material;
	// authorityMaterialBytes, when set, gives the two authority sets'
	// materials their own sizes instead (DEFECTS 76: the retention budget
	// holds every material, the authority sets' among them).
	materialBytes          int
	authorityMaterialBytes [2]int
	// bodyFill bytes are put in the CEB's commitments field; bodyFillByPlan,
	// when set, gives them per CEB plan instead.
	bodyFill       int
	bodyFillByPlan map[string]int
	// minimal sets every free CEB field the format only requires to be
	// non-empty to one byte - the programme id, the supply authority set id,
	// the manifest id, the authority set ids, the dependencies' kinds and ids
	// - and gives the extra references one-byte kinds (opaque bytes,
	// localDependencyGate.go L41): the most references a body holds.
	minimal bool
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
	// The authority sets' material sizes by their reference kind: the CEB sorts
	// its lists after this change, so an index would not follow a set.
	authoritySizes := map[string]int{}
	ceb := sp238NewCEB(t, c.token, 1, plan, func(b *cebBody) {
		b.tokenType = uint32(family)
		b.supplyOrigin, b.supplyOriginShard = bytes.Clone(origin), coord.ComputeId(origin)
		if c.minimal {
			b.programID, b.supplyAuthoritySetID, b.manifest.ID = []byte{'p'}, []byte{'s'}, []byte{'m'}
			b.authorities[0].setID, b.authorities[1].setID = []byte{'a'}, []byte{'b'}
			b.dependencies[0].Kind, b.dependencies[0].ID = []byte{0xfd}, []byte{'n'}
			b.dependencies[1].Kind, b.dependencies[1].ID = []byte{0xfe}, []byte{'q'}
			for i := range b.dependencies {
				b.dependencies[i].Hash = sp226Hash([]byte("synthetic material of " + string(b.dependencies[i].Kind)))
			}
		}
		for i := 0; i < c.extraRefs; i++ {
			name := fmt.Sprintf("%03d", i)
			if c.minimal {
				name = string([]byte{byte(i + 1)})
			}
			b.dependencies = append(b.dependencies, LocalDependencyReference{[]byte(name), []byte{1}, []byte{1},
				sp226Hash([]byte("synthetic material of " + name))})
		}
		if c.bodyFill > 0 {
			b.commitments = bytes.Repeat([]byte{0x33}, c.bodyFill)
		}
		if c.materialBytes > 0 {
			for i := range b.authorities {
				kind := b.authorities[i].reference().Kind
				authoritySizes[string(kind)] = c.authorityMaterial(i)
				b.authorities[i].hash = sp226Hash(sp238SConfigMaterial(kind, authoritySizes[string(kind)]))
			}
			b.manifest.Hash = sp226Hash(sp238SConfigMaterial(b.manifest.Kind, c.materialBytes))
			for i := range b.dependencies {
				b.dependencies[i].Hash = sp226Hash(sp238SConfigMaterial(b.dependencies[i].Kind, c.materialBytes))
			}
		}
	})
	if c.materialBytes > 0 {
		for i, r := range ceb.references {
			size := c.materialBytes
			if authority, isAuthority := authoritySizes[string(r.Kind)]; isAuthority {
				size = authority
			}
			ceb.materials[i] = sp238SConfigMaterial(r.Kind, size)
		}
	}
	return ceb
}

// authorityMaterial is the size of the i-th authority set's material.
func (c sp238SConfig) authorityMaterial(i int) int {
	if c.authorityMaterialBytes[i] > 0 {
		return c.authorityMaterialBytes[i]
	}
	return c.materialBytes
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

// sp238SMinimalCertificates are the smallest three certificates an
// activation of an ordinary token admits (activationHost.go L280-295: the
// admission, PA and PR slots; decodeScopedAuthorityProof, protectedAdmission.go
// L355-378). What fixes each byte of one certificate, a frame of seven fields:
//   - the set id: any non-empty length (an empty one is refused; the set
//     body's id, authoritySetVersion.go L57), so 1 byte;
//   - the set hash: the hasher's size, 32;
//   - the version, not-before and until: 8 each;
//   - the indices: one 8-byte index per signature;
//   - the signatures: Ed25519, 64 bytes each (authoritySignatures.go L88-97);
//     their number at least the threshold, which for the smallest roster of
//     5 members is 3 (ceil(3n/5), authoritySignatures.go L20-36).
func sp238SMinimalCertificates(t *testing.T, codec *registrationRecords, id []byte) (certificate, certificates []byte) {
	t.Helper()
	u64 := func(v byte) []byte { return []byte{0, 0, 0, 0, 0, 0, 0, v} }
	indices, err := codec.frame(u64(0), u64(1), u64(2))
	require.NoError(t, err)
	signatures, err := codec.frame(bytes.Repeat([]byte{1}, 64), bytes.Repeat([]byte{2}, 64), bytes.Repeat([]byte{3}, 64))
	require.NoError(t, err)
	certificate, err = codec.frame(id, bytes.Repeat([]byte{9}, 32), u64(1), u64(0), u64(9), indices, signatures)
	require.NoError(t, err)
	certificates, err = codec.frame(certificate, certificate, certificate)
	require.NoError(t, err)
	return certificate, certificates
}

// sp238SGenesisBound is the largest genesis CEB an activation frames at the
// record bound with the token, the 32-byte intent id and the certificates
// (activationRecords.go L83: frame(token, action, genesis, certificates)).
func sp238SGenesisBound(t *testing.T, codec *registrationRecords, token, certificates []byte) int {
	t.Helper()
	action := bytes.Repeat([]byte{4}, 32)
	g := 0
	for {
		if _, err := codec.frame(token, action, make([]byte, g+1), certificates); err != nil {
			return g
		}
		g++
	}
}

// DEFECTS 76, the bound a SetupPhase leg's CEB lives under (Lane H's
// finding, verified): the genesis CEB a shard reads was activated, and the
// activation frames it with the token, the intent id and the certificates at
// the record bound. With the smallest admissible certificates (909 bytes)
// and a 17-character token the genesis is at most 3,128 bytes; with Lane H's
// world's certificates (32-byte set ids, 1,002 bytes) 3,035.
func TestQualSP238SSetupPhaseGenesisActivationBound(t *testing.T) {
	codec := sp238CEBCodec(t)
	token := []byte("ABCDEFGHIJ-abcdef")
	limits := scopedAuthorityLimits{members: 5, proofs: 3, bytes: 4096, lifetime: 1000}
	empty, _ := sp238SMinimalCertificates(t, codec, nil)
	_, err := decodeScopedAuthorityProof(codec, limits, empty, activationSlots[0])
	require.ErrorIs(t, err, errInvalidAuthoritySignatures, "a certificate with an empty set id is refused")
	one, smallest := sp238SMinimalCertificates(t, codec, []byte{'a'})
	_, err = decodeScopedAuthorityProof(codec, limits, one, activationSlots[0])
	require.NoError(t, err, "a 1-byte set id is admitted")
	require.Len(t, one, 300)
	require.Len(t, smallest, 909)
	_, laneH := sp238SMinimalCertificates(t, codec, bytes.Repeat([]byte{'a'}, 32))
	require.Len(t, laneH, 1002, "Lane H's world's certificates")
	require.Equal(t, 3128, sp238SGenesisBound(t, codec, token, smallest))
	require.Equal(t, 3035, sp238SGenesisBound(t, codec, token, laneH))
}

// sp238SRetentionFrontier is the admissible frontier of the materials
// (DEFECTS 76, the definition agreed by Lane H and Lane S and accepted by
// Claude A): every material a setup leg reads was retained once against the
// chain-global D07 budget (dependencyRetention.go; programmeAuthority-
// Installation.go L48, L225-240; chargeRecords counts len(key) + len(value)),
// whose limits in the re-locked package are Records 100, RetainedBytes 65,536,
// NewRecordsPerEpoch 100 (evidence/sp2_13_relock_h_20261130/assembly_r2/run1/
// genesis/NATIVE_CANONICAL_GENESIS_INPUT_R05.json L89-92).
//
// DEFECTS 76 (B): at the MEASURED prior records of the product path - Lane
// H's ledger e77b1e63ac (TestQualSP238PriorRecordsLedger), every record from
// the genesis to the ActivationState driver's materials built with the
// product's own encoder or owner at the agreed smallest inputs: 43 records,
// 17,331 bytes at F = 8 (the family name MetaESDT); the genesis CEB at its
// 3,128-byte bound and the two authority set bodies at their smallest valid
// 328 and 297 bytes are among them (ledger stage 7). Lane H's frontier on that
// ledger (runs ledger_front2_*, ledger_front3_f8): for N extra dependencies (R
// = N + 5) the largest uniform size L of the driver materials the retention
// admits (L + 1 refused). R = 58 is the most: the package's 100 records less
// the ledger's 43 leave 57, for the driver's materials and its funding record;
// 59 references are refused at every L. The list below is his (F = 8), in
// ascending R; R = 50 and 52 are not on it.
// SUPERSEDES 0fc747e8de's frontier (N = 50..55, L 1,047..948), which rested
// on prior records the fixture worlds planted without charging (25 records,
// 11,417 bytes) and authority materials of 38 and 54 bytes.
var sp238SRetentionFrontier = []struct{ extraRefs, materialBytes int }{
	{44, 1054}, {46, 1006}, {48, 962}, {49, 942}, {50, 924}, {51, 904}, {52, 887}, {53, 870},
}

// sp238SFrontierConfig is the configuration at a frontier point: the body
// filled up to the genesis bound.
func sp238SFrontierConfig(t *testing.T, extraRefs, materialBytes int) sp238SConfig {
	t.Helper()
	codec := sp238CEBCodec(t)
	_, smallest := sp238SMinimalCertificates(t, codec, []byte{'a'})
	// MetaESDT: the family of the ledger's F = 8, a nonce family. The family's
	// number does not change the class's work (DynamicSFT gives the same, run
	// ledger_probe1); its name enters only the budget, where F = 8 leaves the
	// most room.
	c := sp238SConfig{token: "ABCDEFGHIJ-abcdef", family: core.MetaFungible, minimal: true, extraRefs: extraRefs, materialBytes: materialBytes,
		authorityMaterialBytes: [2]int{328, 297}, bodyFillByPlan: map[string]int{}}
	bound := sp238SGenesisBound(t, codec, []byte(c.token), smallest)
	for _, plan := range []string{"burn-and-retire", "preserve-and-close"} {
		probe := c
		probe.bodyFillByPlan = nil
		for {
			probe.bodyFill++
			if len(sp238SConfigCEB(t, plan, qualContainmentAddress, probe).raw) > bound {
				break
			}
		}
		c.bodyFillByPlan[plan] = probe.bodyFill - 1
	}
	return c
}

// Along the admissible frontier every entry rises with the reference count:
// a reference adds more than the material bytes it takes from the others. So
// each entry's maximum is at the frontier's largest R.
func TestQualSP238SSetupPhaseAlongTheRetentionFrontier(t *testing.T) {
	type entries struct{ source, destination, completion uint64 }
	want := []entries{
		{39759500, 43788000, 12224050}, {40322900, 44539200, 12411850}, {40888100, 45292800, 12600250},
		{41176400, 45677200, 12696350}, {41474600, 46074800, 12795750}, {41751200, 46443600, 12887950},
		{42046550, 46837400, 12986400}, {42336800, 47224400, 13083150},
	}
	var previous entries
	for i, point := range sp238SRetentionFrontier {
		measured, _ := sp238SMeasureSetupPhase(t, sp238SSetupMetaWith(sp238SFrontierConfig(t, point.extraRefs, point.materialBytes)))
		s, d, c, _ := sp238SPricedEntries(measured)
		got := entries{s, d, c}
		require.Equal(t, want[i], got, "N = %d, L = %d", point.extraRefs, point.materialBytes)
		if i > 0 {
			require.Greater(t, got.source, previous.source, "Source rises along the frontier")
			require.Greater(t, got.destination, previous.destination, "Destination rises along the frontier")
			require.Greater(t, got.completion, previous.completion, "Completion rises along the frontier")
		}
		previous = got
	}
}

// DEFECTS 76, the maximum: every entry at its own maximum over the admissible
// joint configurations - the space the product path admits on a chain where
// the token is alone, under the package's limits, at the product path's own
// prior records (DEFECTS 76 (B), Lane H's ledger e77b1e63ac: 43 records,
// 17,331 bytes at F = 8). ONE configuration maximises Source, Destination and
// Completion alike:
//   - the genesis CEB at its ACTIVATION bound, 3,128 bytes (the smallest
//     admissible certificates, a 17-character token; TestQualSP238SSetup-
//     PhaseGenesisActivationBound);
//   - every free field at one byte and the most references the retention
//     admits: 53 beyond the world's 5 (R = 58; 59 are refused at every size,
//     Lane H's runs ledger_front2_*, ledger_front3_f8), the bytes left to the
//     bound in the commitments field (119 burn-and-retire, 116 preserve-and-
//     close) - the body bound no longer binds R, the retention does;
//   - the materials at the frontier's point for R = 58: 870 bytes each, the
//     two authority sets' bodies at their smallest valid 328 and 297
//     (sp238SRetentionFrontier; every entry rises along it, TestQualSP238S-
//     SetupPhaseAlongTheRetentionFrontier);
//   - the token at 17 characters; a nonce family, MetaESDT (F = 8);
//   - both plans, both phases, every shard measured; each entry the largest.
//
// The network domain and the family's name enter no record of the class.
// Priced by Lane H's rule; Success and Refund 0 (DEFECTS 80, 72/73).
// SUPERSEDES 0fc747e8de's maximum (R = 60, materials 948, authority materials
// 38 and 54, at prior records the fixture worlds planted without charging:
// Source 43,796,450, Destination 49,170,600, Completion 13,569,700, open
// 232,017,350), 0ab3641780's (materials at 4,096 bytes: open 403,632,950) and
// 197e3b7895's (R = 77: open 498,063,350).
// PROVISIONAL and SYNTHETIC (owner decision entry 50, B1; entry 59-A).
func TestQualSP238SSetupPhaseCarrierPriceAtTheMaximum(t *testing.T) {
	last := sp238SRetentionFrontier[len(sp238SRetentionFrontier)-1]
	c := sp238SFrontierConfig(t, last.extraRefs, last.materialBytes)
	require.Equal(t, 58, c.extraRefs+5, "R = 58, the frontier's largest")
	require.Equal(t, map[string]int{"burn-and-retire": 119, "preserve-and-close": 116}, c.bodyFillByPlan)
	codec := sp238CEBCodec(t)
	_, smallest := sp238SMinimalCertificates(t, codec, []byte{'a'})
	bound := sp238SGenesisBound(t, codec, []byte(c.token), smallest)
	for _, plan := range []string{"burn-and-retire", "preserve-and-close"} {
		at := c
		at.bodyFill, at.bodyFillByPlan = c.bodyFillByPlan[plan], nil
		ceb := sp238SConfigCEB(t, plan, qualContainmentAddress, at)
		require.Len(t, ceb.references, 58, "%s: R = 58", plan)
		require.Len(t, ceb.raw, bound, "%s: the genesis at the activation bound", plan)
		for i, material := range ceb.materials {
			if bytes.HasPrefix(ceb.references[i].Kind, []byte(cebAuthorityKind)) {
				require.Contains(t, []int{328, 297}, len(material))
				continue
			}
			require.Len(t, material, 870, "the frontier's size at R = 58")
		}
		// One reference more still fits the activation bound: what refuses R =
		// 59 is the retention (Lane H's runs), not the body.
		more := at
		more.extraRefs, more.bodyFill = c.extraRefs+1, 0
		over := sp238SConfigCEB(t, plan, qualContainmentAddress, more)
		require.LessOrEqual(t, len(over.raw), bound, "%s: R = 59 is within the body bound", plan)
	}
	measured, longest := sp238SMeasureSetupPhase(t, sp238SSetupMetaWith(c))
	source, destination, completion, carried := sp238SPricedEntries(measured)
	require.Equal(t, 57, carried, "the longest success callback: 5 bytes of token more")
	require.Equal(t, 38, longest, "the exact route-only refusal text measured")
	proposed := CarrierPrice{Source: source, Destination: destination, Success: 0, Refund: 0, Completion: completion}
	t.Logf("SP2-38_S_PRICE_MAX provisional SetupPhase %+v", proposed)
	require.Equal(t, CarrierPrice{Source: 42336800, Destination: 47224400, Success: 0, Refund: 0, Completion: 13083150}, proposed)
	leg, err := carrierLegGas(proposed)
	require.NoError(t, err)
	require.EqualValues(t, 60307550, leg, "Destination + Completion")
	open := proposed.Source + 3*leg
	require.EqualValues(t, 223259450, open, "an open on three shards")
	require.Less(t, open, uint64(600000000), "below MaxGasLimitPerTx from epoch 1")
}
