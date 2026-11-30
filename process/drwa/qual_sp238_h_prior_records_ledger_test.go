package drwa

import (
	"bytes"
	"encoding/binary"
	"encoding/hex"
	"fmt"
	"testing"

	"github.com/multiversx/mx-chain-core-go/core"
	"github.com/multiversx/mx-chain-core-go/hashing/blake2b"
	"github.com/multiversx/mx-chain-core-go/marshal"
	"github.com/multiversx/mx-chain-crypto-go/signing"
	"github.com/multiversx/mx-chain-crypto-go/signing/ed25519"
	vmcommon "github.com/multiversx/mx-chain-vm-common-go"
	"github.com/stretchr/testify/require"

	"github.com/multiversx/mx-chain-go/common"
	"github.com/multiversx/mx-chain-go/config"
	"github.com/multiversx/mx-chain-go/testscommon/drwaBuilders"
)

// DEFECTS item 76 (B): the records the product path charges to the
// chain-global retained-record budget for the ONLY token of a fresh chain,
// from genesis to the ActivationState driver's materials, each built with the
// product's own encoder or owner at the smallest inputs the agreed admissible
// space allows, and measured (key + value bytes; one record each unless said).
// The agreed space (Claude A, 30 November 2026): H = 32 (blake2b), the
// 17-character token, the 32-byte network domain (also the admission scope's
// domain), N = 3 execution shards, a one-byte programme id, the package's
// admission and independent roles (NATIVE_CANONICAL_GENESIS_INPUT_R05.json
// L82/L87), two programme authority sets in the intent (the Program
// Administration set, role "Program Administration Authority", and one more,
// role one byte, set ids one byte), DynamicESDT active (two admin effects per
// token, enableEpochs L319), and the family F of 8 (MetaESDT) or 23
// (DynamicSemiFungibleESDT).

type sp238LedgerEntry struct {
	stage, record string
	records       int
	bytes         int
}

type sp238Ledger struct {
	t       *testing.T
	entries []sp238LedgerEntry
}

func (l *sp238Ledger) add(stage, record string, records, bytes int) {
	l.entries = append(l.entries, sp238LedgerEntry{stage, record, records, bytes})
}

func (l *sp238Ledger) total() (int, int) {
	records, size := 0, 0
	for _, e := range l.entries {
		records, size = records+e.records, size+e.bytes
	}
	return records, size
}

func (l *sp238Ledger) stage(stage string) (int, int) {
	records, size := 0, 0
	for _, e := range l.entries {
		if e.stage == stage {
			records, size = records+e.records, size+e.bytes
		}
	}
	return records, size
}

// sp238LedgerKeys returns n distinct Ed25519 public keys (the product's own
// key generator; programmeAuthorityPublicKeys decodes them).
func sp238LedgerKeys(t *testing.T, n int) [][]byte {
	t.Helper()
	keygen := signing.NewKeyGenerator(ed25519.NewEd25519())
	keys := make([][]byte, n)
	for i := range keys {
		_, public := keygen.GeneratePair()
		raw, err := public.ToByteArray()
		require.NoError(t, err)
		keys[i] = raw
	}
	return keys
}

// The ledger's inputs.
const (
	sp238LedgerToken  = "ABCDEFGHIJ-abcdef"
	sp238LedgerShards = 3
)

var (
	sp238LedgerAdmissionRole   = []byte("refdemo-admission")
	sp238LedgerIndependentRole = []byte("refdemo-independent")
)

func sp238LedgerDomain(t *testing.T) []byte {
	t.Helper()
	domain, err := common.ComputeDRWANetworkDomain([]byte("1"), bytes.Repeat([]byte{0x47}, 32), blake2b.NewBlake2b())
	require.NoError(t, err)
	require.Len(t, domain, 32)
	return domain
}

func sp238LedgerFamily(f int) string {
	if f == 8 {
		return core.MetaESDT
	}
	return core.DynamicSFTESDT
}

// sp238LedgerMeasure builds the ledger for family length f.
func sp238LedgerMeasure(t *testing.T, f int) *sp238Ledger {
	t.Helper()
	l := &sp238Ledger{t: t}
	m, h := &marshal.GogoProtoMarshalizer{}, blake2b.NewBlake2b()
	hash := func(raw []byte) []byte { return h.Compute(string(raw)) }
	codec, err := newRegistrationRecords(qualRegistrationStore(t, 0), m, h, 4096)
	require.NoError(t, err)
	bodies, err := newAuthorityBodyCodec(codec, authorityBodyBounds{4096, 2048, 64, 10})
	require.NoError(t, err)
	frame := func(fields ...[]byte) []byte {
		out, e := codec.frame(fields...)
		require.NoError(t, e)
		return out
	}
	u64 := func(v uint64) []byte { return binary.BigEndian.AppendUint64(nil, v) }
	h32 := func(seed string) []byte { return hash([]byte(seed)) }
	token := []byte(sp238LedgerToken)
	require.Len(t, token, 17)
	domain := sp238LedgerDomain(t)
	family := []byte(sp238LedgerFamily(f))
	require.Len(t, family, f)
	owner, programme := bytes.Repeat([]byte{1}, 32), []byte("p")
	keys := sp238LedgerKeys(t, 15)

	// 0. Genesis: the product's own writer over a fresh store
	// (initialProgrammeGenesis.go L87-158), with the smallest appointment
	// (authoritySetVersion.go L128-163: owner 32, programme one byte, the two
	// bodies at threshold 3 of 5, set ids one byte) and the smallest class list
	// (one network-subject class with a one-byte name; actionClassParameter.go
	// L29; governedActionRecords.go L87-98).
	admissionBody := drwaBuilders.SetBody([]byte("a"), 1, 3, keys[0:5], sp238LedgerAdmissionRole, owner, programme)
	independentBody := drwaBuilders.SetBody([]byte("i"), 1, 3, keys[5:10], sp238LedgerIndependentRole, owner, programme)
	raw := drwaBuilders.Frame([]byte(initialAppointmentTag), owner, programme, admissionBody, independentBody, h32("commitment"))
	limits := qualStageALimits()
	limits.AdmissionRole, limits.IndependentRole = sp238LedgerAdmissionRole, sp238LedgerIndependentRole
	evidence, err := DecodeInitialProgrammeEvidence(raw, "synthetic", "ledger", limits, m, h)
	require.NoError(t, err)
	db := qualGenesisAccounts(t, false)
	minimum := sp238Minimum([]config.DRWAActionClass{{Name: "a", SubjectKind: 4}})
	stage, err := PrepareInitialProgrammeGenesis(db, []InitialProgrammeEvidence{evidence}, limits, minimum, m, h, 0)
	require.NoError(t, err)
	boundary, err := NewRollbackContainment(db)
	require.NoError(t, err)
	require.NoError(t, boundary.Execute(func() (*vmcommon.VMOutput, error) { return nil, stage() }))
	budget := qualRegistryValue(t, &qualNativeStore{AccountsAdapter: db}, scopedAdmissionPrefix+"budget")
	require.Len(t, budget, 32)
	l.add("0 genesis", "the closed set, as the budget record counts it", int(binary.BigEndian.Uint64(budget)), int(binary.BigEndian.Uint64(budget[8:])))

	// 1. Enrolment (scopedAdmissionRecords.go L1272-1274; authoritySetVersion.go
	// L284-313): the product's own writes of the appointment's purpose heads.
	savedDomain := qualFixtureDomain
	t.Cleanup(func() { qualFixtureDomain = savedDomain })
	qualFixtureDomain = string(domain)
	scoped := qualScopedNew(t)
	admission, err := bodies.decode(admissionBody)
	require.NoError(t, err)
	independent, err := bodies.decode(independentBody)
	require.NoError(t, err)
	writes, err := scoped.records.initialPurposeWrites(&initialAppointment{owner: owner, programme: programme, commitment: h32("commitment"),
		admission: admission, independent: independent})
	require.NoError(t, err)
	require.Len(t, writes, 4)
	for _, w := range writes {
		l.add("1 enrolment", string(w.key[:len(scopedAdmissionPrefix)+7]), 1, len(w.key)+len(w.value))
	}

	// 2. The admission decision (scopedAdmissionRecords.go L785-884; charge
	// L306): decision (key 36 + H), standing (8 bytes) and the withdrawal
	// tombstone's reserved room (key 37 + H, the decision body's length).
	decision, _, err := scoped.records.decisionBody(scopedAdmissionDecision{owner: owner, program: programme, issuer: bytes.Repeat([]byte{2}, 32),
		version: []byte("v"), commitment: []byte("c"), authority: h32("authority"), validUntil: 5000000})
	require.NoError(t, err)
	l.add("2 decision", "decision", 1, len(scopedAdmissionPrefix+"decision@")+32+len(decision))
	l.add("2 decision", "standing", 1, len(scopedAdmissionPrefix+"standing@")+32+8)
	l.add("2 decision", "withdrawal tombstone room", 1, len(scopedAdmissionPrefix+"withdrawn@")+32+len(decision))

	// 3. The bootstrap intent, OPEN (registrationAdmission.go L366-430): the
	// product's encoder over the smallest valid body (registrationRecords.go
	// L156-193): the decision above, the PA set (role 32) and one more set
	// (role one byte), every free field one byte.
	pa := drwaBuilders.SetBody([]byte("A"), 1, 3, keys[0:5], []byte(registrationPARole), owner, programme)
	second := drwaBuilders.SetBody([]byte("B"), 1, 3, keys[10:15], []byte("r"), owner, programme)
	paBody, err := bodies.decode(pa)
	require.NoError(t, err)
	secondBody, err := bodies.decode(second)
	require.NoError(t, err)
	intentBody := bootstrapIntentBody{networkDomain: domain, issuer: bytes.Repeat([]byte{2}, 32), programID: programme, intentNonce: []byte("n"),
		requestedTokenFamily: family, creationProfile: []byte("c"), nameCommitment: h32("name"), tickerCommitment: h32("ticker"),
		propertyCommitment: h32("property"), publicSchemaProfile: []byte("s"), issuerProgramAdmissionDecision: decision,
		proposedProgramAuthoritySetBodies: [][]byte{pa, second}, proposedProgramAuthoritySetHashes: [][]byte{paBody.hash, secondBody.hash},
		closurePlan: []byte("burn-and-retire"), networkProfile: []byte("w"), expiry: 5000000}
	e, err := codec.encodeBody(intentBody)
	require.NoError(t, err)
	intentKey := len(registrationIntentPrefix) + 32
	l.add("3 intent", "intent OPEN", 1, intentKey+len(frame(e, []byte("OPEN"), nil)))

	// 4. Token registration (registrationAdmission.go L297, carrierFunding.go
	// L319, registrationEffectsOwner.go L248, convergenceCanonicalHost.go
	// L289/L296; values registrationRecords.go L308-324).
	l.add("4 registration", "activation (BootstrapDeny)", 1, len(registrationActivationPrefix)+len(token)+len(frame(token, h32("id"), []byte("BootstrapDeny"))))
	l.add("4 registration", "association", 1, len(registrationAssociationPrefix)+len(token)+
		len(frame(token, h32("id"), h32("digest"), e, ReservedManagerAddress())))
	l.add("4 registration", "intent OPEN -> CONSUMED (growth, no record)", 0, len(frame(e, []byte("CONSUMED"), token))-len(frame(e, []byte("OPEN"), nil)))
	funding := &CarrierFunding{codec: codec}
	fundingValue, err := funding.encode(h32("binding"), &CarrierFundingState{Identity: h32("identity"), Legs: 3, Outcomes: make([]byte, 32)})
	require.NoError(t, err)
	fundingRecord := len(carrierFundingPrefix) + 32 + len(fundingValue)
	l.add("4 registration", "registry-delta funding", 1, fundingRecord)
	withheldKey := frame(token)
	l.add("4 registration", "withheld results (no item)", 1, len(registrationEffectsPrefix)+len(withheldKey)+len(frame(u64(0))))
	l.add("4 registration", "convergence receipt", 1, len(convergenceReceiptPrefix)+32+32)
	ids := [][]byte{{0, 0, 0, 0}, {0, 0, 0, 1}, {0, 0, 0, 2}}
	transition := convergenceTransition{action: h32("action"), digest: h32("digest"), token: token, target: h32("target"),
		dependencies: h32("dependencies"), requiredSet: hash(frame(ids...)), version: 1, shards: []uint32{0, 1, 2},
		context: &convergencePhaseContext{family: []byte(ConvergenceFamilyBootstrap), phase: []byte(bootstrapReadinessPhase),
			lineage: frame(domain, token, h32("id"), h32("digest"), []byte("CONSUMED")), predecessor: h32("predecessor")}}
	_, _, reserved, err := (&convergenceRecords{codec: codec, maxShards: sp238LedgerShards}).reservedByCreate(transition)
	require.NoError(t, err)
	l.add("4 registration", "convergence progress reservation", 1, int(reserved))

	// 5. Programme-authority installation (programmeAuthorityInstallation.go
	// L240): each set body, and the token's bundle record.
	l.add("5 installation", "PA set", 1, len(programmeAuthoritySetPrefix)+32+len(pa))
	l.add("5 installation", "second set", 1, len(programmeAuthoritySetPrefix)+32+len(second))
	l.add("5 installation", "token bundle", 1, len(programmeAuthorityTokenPrefix)+len(token)+len(frame(h32("bundle"), frame(paBody.hash, secondBody.hash))))

	// 6. Burn readiness, two admin effects (burnForAllReadiness.go L295;
	// adminEffectOrigin.go L454/L466): each a funding record, an open-effect
	// record and N legs, and the token's burn readiness record.
	policyLegs := make([][]byte, sp238LedgerShards)
	for i := range policyLegs {
		policyLegs[i] = frame(binary.BigEndian.AppendUint32(nil, uint32(i)), bytes.Repeat([]byte{3}, 32), h32("result"))
	}
	policy := frame(append([][]byte{[]byte("ACK_SET")}, policyLegs...)...)
	effects := &AdminEffects{codec: codec}
	carrier := &adminCarrier{codec: codec, domain: domain}
	for _, effect := range []struct {
		function string
		payload  []byte
	}{
		{"ESDTSetTokenType", []byte("ESDTSetTokenType@" + hex.EncodeToString(token) + "@" + hex.EncodeToString(family))},
		{"ESDTUnSetBurnRoleForAll", []byte("ESDTUnSetBurnRoleForAll@" + hex.EncodeToString(token))},
	} {
		l.add("6 burn readiness", "admin-effect funding ("+effect.function+")", 1, fundingRecord)
		open, err := effects.encode(&OpenAdminEffect{EffectID: h32("effect"), TokenID: token, TokenType: family, Origin: h32("origin"), Epoch: 2,
			ContextHash: h32("context"), Commitment: h32("commitment"), Legs: sp238LedgerShards, Acknowledged: make([]byte, 1)}, policy)
		require.NoError(t, err)
		l.add("6 burn readiness", "open effect ("+effect.function+")", 1, len(openEffectPrefix)+32+len(open))
		for leg := uint32(0); leg < sp238LedgerShards; leg++ {
			normalized, err := carrier.normalized(effect.payload, []byte(effect.function))
			require.NoError(t, err)
			envelope, err := carrier.encode(adminEffectEnvelope{effectID: h32("effect"), legID: h32(fmt.Sprint("leg", leg)),
				operation: []byte("DRWAApplyTokenAdmin"), origin: h32("origin"), openCommitment: h32("commitment"), tokenID: token, tokenType: family,
				binding: []byte(registrationGenesisBinding), cebEpoch: registrationGenesisEpoch, normalizedDigest: normalized, discriminator: []byte(effect.function),
				payload: effect.payload, targetShard: leg, targetKey: bytes.Repeat([]byte{3}, 32), predecessor: h32("predecessor"),
				result: h32("result"), gasVersion: h32("identity"), workLimit: 1})
			require.NoError(t, err)
			l.add("6 burn readiness", "leg ("+effect.function+")", 1, len(openEffectLegPrefix)+32+len(envelope))
		}
	}
	readiness := &BurnForAllReadiness{codec: codec}
	readinessValue, err := readiness.encode(token, &burnReadinessRecord{family: family, shards: sp238LedgerShards, typeEffect: h32("type"), unsetEffect: h32("unset")})
	require.NoError(t, err)
	l.add("6 burn readiness", "burn readiness", 1, len(burnReadinessPrefix)+len(token)+len(readinessValue))

	// 7. BootstrapState replication (bootstrapStateOrigin.go L262-283): its
	// funding record and the two authority materials it retains under the
	// local-dependency keys (kind "authority:" + role, the set's id and
	// version; bootstrapReadiness.go L24-39).
	l.add("7 bootstrap state", "funding", 1, fundingRecord)
	references, err := bootstrapAuthorityReferences(bodies, intentBody)
	require.NoError(t, err)
	for i, r := range references {
		identity := frame(r.Kind, r.ID, r.Version)
		l.add("7 bootstrap state", "authority material "+string(r.Kind), 1, len(currentLocalDependencyPrefix)+len(identity)+len([][]byte{pa, second}[i]))
	}

	// 8. Activation (activationRecords.go L319; convergenceCanonicalHost.go
	// L521): the genesis CEB at its activation bound (3,128 bytes), the current
	// pointer, the lifecycle record, the Activation record's growth to Active,
	// and the readiness phase's parent receipt.
	tokenFrame := frame(token)
	l.add("8 activation", "CEB body (at the bound)", 1, len(currentLocalBodyPrefix)+len(frame(token, u64(1)))+3128)
	l.add("8 activation", "current pointer", 1, len(currentLocalPointerPrefix)+len(tokenFrame)+len(frame(u64(1), h32("genesis"))))
	l.add("8 activation", "lifecycle", 1, len(lifecycleRecordPrefix)+len(tokenFrame)+len(frame(token, u64(1), []byte("SETUP"))))
	active, err := codec.frameBatch(true, token, h32("id"), []byte("Active"), h32("commitment"))
	require.NoError(t, err)
	l.add("8 activation", "Activation record BootstrapDeny -> Active (growth, no record)", 0,
		len(active)-len(frame(token, h32("id"), []byte("BootstrapDeny"))))
	l.add("8 activation", "parent receipt", 1, len(convergenceParentPrefix)+32+len(frame(h32("binding"), h32("commitment"))))
	return l
}

// sp238PriorRecordsPinned are the ledger's measured figures per stage
// (records, key + value bytes), for F = 8 and F = 23.
var sp238PriorRecordsPinned = map[int]map[string][2]int{
	8: {"0 genesis": {8, 1201}, "1 enrolment": {4, 1266}, "2 decision": {3, 355}, "3 intent": {1, 1073}, "4 registration": {6, 2541},
		"5 installation": {3, 908}, "6 burn readiness": {11, 5492}, "7 bootstrap state": {3, 1006}, "8 activation": {4, 3489}},
	23: {"0 genesis": {8, 1201}, "1 enrolment": {4, 1266}, "2 decision": {3, 355}, "3 intent": {1, 1088}, "4 registration": {6, 2556},
		"5 installation": {3, 908}, "6 burn readiness": {11, 5717}, "7 bootstrap state": {3, 1006}, "8 activation": {4, 3489}},
}

// The ledger, pinned. Totals: F = 8, 43 records, 17,331 bytes; F = 23, 43
// records, 17,586 bytes. At F = 23 every record the joined world writes
// through the product path has exactly its measured size there (runs
// d76b_charge_1, d76b_leaves_1: carrier funding 254, receipt 94, progress
// reservation 822, open effect 584, set-type leg 658, unset leg 625, burn
// readiness 192, parent 129, current pointer 85, lifecycle 76, token bundle
// 155, Activation 120 + 27). With the package's limits (Records 100,
// RetainedBytes 65,536, NewRecordsPerEpoch 100) the ActivationState driver
// then has 57 records for its materials and its funding record: at most 56
// materials, so at most 58 references (runs ledger_front2_*, ledger_front3_f8:
// 59 references are refused at every L).
func TestQualSP238PriorRecordsLedger(t *testing.T) {
	for _, f := range []int{8, 23} {
		t.Run(fmt.Sprintf("F%d", f), func(t *testing.T) {
			l := sp238LedgerMeasure(t, f)
			for _, e := range l.entries {
				t.Logf("LEDGER F=%d | %-16s | %-60s | %d | %d", f, e.stage, e.record, e.records, e.bytes)
			}
			for stage, want := range sp238PriorRecordsPinned[f] {
				records, size := l.stage(stage)
				require.Equal(t, want, [2]int{records, size}, "F=%d %s", f, stage)
			}
			records, size := l.total()
			require.Equal(t, 43, records, "F=%d records", f)
			require.Equal(t, map[int]int{8: 17331, 23: 17586}[f], size, "F=%d bytes", f)
		})
	}
}
