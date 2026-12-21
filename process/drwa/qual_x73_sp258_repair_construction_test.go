package drwa

import (
	"bytes"
	"errors"
	"math/big"
	"testing"

	"github.com/multiversx/mx-chain-core-go/core"
	"github.com/stretchr/testify/require"
)

// x73RepairSource is a test construction oracle, never a production support
// source or a claim that the open D08 acceptance has been supplied.
type x73RepairSource struct {
	evidence                planeRepairEvidence
	err                     error
	action, release, parent []byte
}

func (s *x73RepairSource) readVerifiedPlaneRepairEvidence(action, release, parent []byte) (planeRepairEvidence, error) {
	s.action, s.release, s.parent = bytes.Clone(action), bytes.Clone(release), bytes.Clone(parent)
	return s.evidence, s.err
}

type x73RepairRootReader struct {
	reads map[RootLineage]RootLocalEffectivityRead
	err   error
}

func (r *x73RepairRootReader) ReadVerifiedLocalRootEffectivity(_ uint32, lineage RootLineage) (RootLocalEffectivityRead, error) {
	if r.err != nil {
		return RootLocalEffectivityRead{}, r.err
	}
	return r.reads[lineage], nil
}

func (r *x73RepairRootReader) IsInterfaceNil() bool { return r == nil }

func x73RepairProgress(phase RootFencePhase) RootTransitionProgress {
	old := RootAuthorityVersion{Version: 1, Hash: []byte("old")}
	target := RootAuthorityVersion{Version: 2, Hash: []byte("target")}
	p := RootTransitionProgress{TransitionID: []byte("repair"), Lineage: RootNetworkGovernance,
		Old: old, Target: target, Current: old, Phase: phase, Active: true, Shards: 2}
	all := func() []uint32 { return []uint32{0, 1} }
	switch phase {
	case RootFenceDisseminating:
		p.FenceACK = []uint32{0}
	case RootFenceTargetReadiness:
		p.FenceACK, p.TargetReadyACK = all(), []uint32{1}
	case RootFenceCurrentConvergence:
		p.Current = target
		p.FenceACK, p.TargetReadyACK, p.CurrentACK = all(), all(), []uint32{0}
	case RootFenceClearConvergence:
		p.Current, p.Active = target, false
		p.FenceACK, p.TargetReadyACK, p.CurrentACK, p.ClearACK = all(), all(), all(), []uint32{1}
	case RootFenceTerminal:
		p.Current, p.Active = target, false
		p.FenceACK, p.TargetReadyACK, p.CurrentACK, p.ClearACK = all(), all(), all(), all()
	}
	return p
}

func x73RepairFixture() (networkPlaneObservation, *x73RepairSource) {
	fill := func(b byte) []byte { return bytes.Repeat([]byte{b}, 32) }
	ready := networkPlaneObservation{family: networkReleaseFamily, mode: "FAIL_SAFE",
		action: fill(1), release: fill(2), prior: fill(3), dependencies: fill(4), headCommitment: fill(5),
		releaseParent: fill(6), submitted: true, canonical: true, allACK: true,
		applied: []bool{true, true}, acknowledged: []bool{true, true}}
	categories := []string{"current CEB", "prepared CEB", "decision/certificate", "pending effect",
		"pricing/funding", "restriction", "replay/continuation", "terminal"}
	reference := &repairFixtureMeaningSupplier{byKey: make(map[repairFixtureMeaningKey][]byte)}
	actual := &repairFixtureMeaningSupplier{byKey: make(map[repairFixtureMeaningKey][]byte)}
	var inventory []repairCategoryInventory
	var lastUses []repairLastUseObservation
	var resources []repairInterpretationResource
	var resourceBytes uint64
	for i, category := range categories {
		entry := repairCategoryInventory{category: category}
		if i < 3 {
			subject := repairMeaningSubject{category: category, identity: "required"}
			original := "older"
			if i == 0 {
				original = "unsafe"
			}
			pair := repairMeaningPair{subject: subject, original: original, candidate: "repaired"}
			entry.pairs = []repairMeaningPair{pair}
			reference.byKey[repairFixtureMeaningKey{original, subject}] = []byte(category)
			actual.byKey[repairFixtureMeaningKey{original, subject}] = []byte(category)
			actual.byKey[repairFixtureMeaningKey{"repaired", subject}] = []byte(category)
			lastUses = append(lastUses, repairLastUseObservation{pair: pair,
				occurrences: repairReferenceObservation{original: 1, supplied: 1, matched: 1}, demonstrated: true})
			for _, profile := range []string{original, "repaired"} {
				key, material := []byte(category+"/"+profile), []byte("meaning/"+category)
				resourceBytes += uint64(len(key) + len(material))
				resources = append(resources, repairInterpretationResource{pair: pair, interpretation: profile,
					view: &currentLocalView{keys: [][]byte{key}, materials: [][]byte{material}}})
			}
		}
		inventory = append(inventory, entry)
	}
	tuple := repairReleaseTuple{"release", "network/profile/parser", "gas", "schema"}
	target := RootAuthorityVersion{Version: 2, Hash: []byte("target")}
	reader := &x73RepairRootReader{reads: map[RootLineage]RootLocalEffectivityRead{
		RootNetworkGovernance: {Shard: 0, Read: RootEffectivityRead{Kind: RootFenceProvenAbsent,
			Lineage: RootNetworkGovernance, Current: target}},
	}}
	beforeCEB, afterCEB := syntheticRepairBusinessObservation(), syntheticRepairBusinessObservation()
	beforeSupply := &supplyAccounting{cumulativeIssued: big.NewInt(10), liveSupply: big.NewInt(8), nextSupplyNonce: 3}
	afterSupply := &supplyAccounting{cumulativeIssued: big.NewInt(10), liveSupply: big.NewInt(8), nextSupplyNonce: 3}
	beforePosition := &initializedPositionState{token: []byte("ordinary"), family: core.Fungible, quantity: big.NewInt(8)}
	afterPosition := &initializedPositionState{token: []byte("ordinary"), family: core.Fungible, quantity: big.NewInt(8)}
	source := &x73RepairSource{evidence: planeRepairEvidence{
		nativeProfileResolved: true, qualifiedRelease: true, qualifiedInventory: true,
		actualDefect: true, jointTechnicalAuthority: true, fixedPlanBound: true,
		independentContainment: true, atomicSupportRoleTransition: true,
		repairActionClass: "SAFETY_PROFILE_MIGRATION", repairFields: []string{"profile", "parser", "gas", "static-schema"},
		interpretations: []repairInterpretationRoleObservation{
			{role: "unsafe-active", profile: "unsafe", retained: true},
			{role: "unaffected-required", profile: "older", retained: true, executable: true, qualified: true},
			{role: "repair-candidate", profile: "repaired", retained: true, executable: true, qualified: true},
		},
		interpretationResources: resources,
		interpretationBounds:    repairInterpretationObservationBounds{recordVisits: uint64(len(resources)) + 1, serializedBytes: resourceBytes + 1},
		lastUses:                lastUses,
		prior:                   bytes.Clone(ready.prior), dependencyCommitment: bytes.Clone(ready.dependencies),
		headCommitment: bytes.Clone(ready.headCommitment),
		dependencies: []repairDependencyObservation{{identity: "dependency", actionClass: "SAFETY_PROFILE_MIGRATION",
			phase: "CURRENT", owner: "owner", fixedTarget: "target", requiredForRepair: true, dischargedByLawfulEvidence: true}},
		expectedInventory: inventory, inventory: append([]repairCategoryInventory(nil), inventory...),
		referenceMeanings: reference, meanings: actual,
		expectedAffected: []repairAffectedToken{{token: "ordinary", lifecycle: "OPEN", fixedAction: true}},
		affected:         []repairAffectedToken{{token: "ordinary", lifecycle: "OPEN", fixedAction: true}},
		preservation: []repairAffectedPreservation{{token: "ordinary", beforeLifecycle: "OPEN", afterLifecycle: "REQUALIFYING",
			fixedActionCompleted: true, beforeCEB: beforeCEB, afterCEB: afterCEB,
			beforeSupply: beforeSupply, afterSupply: afterSupply, beforePosition: beforePosition, afterPosition: afterPosition}},
		expectedOwnerPlan: &repairOwnerPlanObservation{owner: "owner", fence: "fence", plan: "plan"},
		observedOwnerPlan: &repairOwnerPlanObservation{owner: "owner", fence: "fence", plan: "plan"},
		releaseRoster:     []uint32{core.MetachainShardId, 0, 1}, releaseTuple: tuple,
		releaseMembers:      []repairReleaseMemberObservation{{core.MetachainShardId, tuple}, {0, tuple}, {1, tuple}},
		completeRootHistory: true,
		rootHistory: [][2]RootTransitionProgress{
			{x73RepairProgress(RootFenceDisseminating), x73RepairProgress(RootFenceTargetReadiness)},
			{x73RepairProgress(RootFenceTargetReadiness), x73RepairProgress(RootFenceCurrentConvergence)},
			{x73RepairProgress(RootFenceCurrentConvergence), x73RepairProgress(RootFenceClearConvergence)},
			{x73RepairProgress(RootFenceClearConvergence), x73RepairProgress(RootFenceTerminal)},
		},
		localFences:      []repairLocalFenceObservation{{shard: 0, lineage: RootNetworkGovernance, expected: target}},
		localFenceReader: reader,
	}}
	return ready, source
}

func TestQualX73SP258RepairExitConstruction(t *testing.T) {
	ready, source := x73RepairFixture()
	got, err := observePlaneRepair(ready, source, 8, 2)
	require.NoError(t, err)
	require.True(t, got.constructionComplete)
	require.True(t, got.readinessComplete)
	require.True(t, got.nativeProfileResolved)
	require.True(t, got.meaningsPreserved)
	require.True(t, got.rootContinuity)
	require.False(t, got.blockedDependency)
	require.True(t, got.affectedSetComplete)
	require.True(t, got.businessPreserved)
	require.True(t, got.authorityComplete)
	require.True(t, got.releaseMembersComplete)
	require.True(t, got.containmentComplete)
	require.True(t, got.measuredHeadroom)
	require.True(t, got.threeInterpretations)
	require.True(t, got.lastUseComplete)
	require.True(t, got.lawfulExitConstruction)
	require.Equal(t, ready.action, source.action)
	require.Equal(t, ready.release, source.release)
	require.Equal(t, ready.releaseParent, source.parent)
	ready, source = x73RepairFixture()
	source.evidence.localFences, source.evidence.localFenceReader = nil, nil
	got, err = observePlaneRepair(ready, source, 8, 2)
	require.NoError(t, err)
	require.True(t, got.constructionComplete, "a complete history needs no invented local step")
	ready, source = x73RepairFixture()
	source.evidence.interpretations = append(source.evidence.interpretations,
		repairInterpretationRoleObservation{role: "retained-audit", profile: "audit", retained: true, executable: true, qualified: true})
	got, err = observePlaneRepair(ready, source, 8, 2)
	require.NoError(t, err)
	require.True(t, got.constructionComplete, "required roles do not select a fixed parser count")
}

func TestQualX73SP258RepairExitConstructionRefusals(t *testing.T) {
	ready, source := x73RepairFixture()
	for _, tc := range []struct {
		name string
		edit func(*planeRepairEvidence)
	}{
		{"unqualified release", func(e *planeRepairEvidence) { e.qualifiedRelease = false }},
		{"unqualified inventory", func(e *planeRepairEvidence) { e.qualifiedInventory = false }},
		{"native profile unresolved", func(e *planeRepairEvidence) { e.nativeProfileResolved = false }},
		{"no actual defect", func(e *planeRepairEvidence) { e.actualDefect = false }},
		{"no joint authority", func(e *planeRepairEvidence) { e.jointTechnicalAuthority = false }},
		{"no fixed plan", func(e *planeRepairEvidence) { e.fixedPlanBound = false }},
		{"no independent containment", func(e *planeRepairEvidence) { e.independentContainment = false }},
		{"business policy changed", func(e *planeRepairEvidence) { e.preservation[0].afterCEB.eligibilityPolicy = []byte("other") }},
		{"supply changed", func(e *planeRepairEvidence) { e.preservation[0].afterSupply.liveSupply = big.NewInt(7) }},
		{"position changed", func(e *planeRepairEvidence) { e.preservation[0].afterPosition.quantity = big.NewInt(7) }},
		{"source lifecycle changed", func(e *planeRepairEvidence) { e.preservation[0].beforeLifecycle = "SETUP" }},
		{"target lifecycle changed", func(e *planeRepairEvidence) { e.preservation[0].afterLifecycle = "OPEN" }},
		{"fixed action unfinished", func(e *planeRepairEvidence) { e.preservation[0].fixedActionCompleted = false }},
		{"preservation missing", func(e *planeRepairEvidence) { e.preservation = nil }},
		{"preservation foreign token", func(e *planeRepairEvidence) { e.preservation[0].token = "other" }},
		{"preservation different member", func(e *planeRepairEvidence) {
			e.preservation[0].token = "other"
			e.preservation[0].beforeCEB.token, e.preservation[0].afterCEB.token = []byte("other"), []byte("other")
			e.preservation[0].beforePosition.token, e.preservation[0].afterPosition.token = []byte("other"), []byte("other")
		}},
		{"support role not atomic", func(e *planeRepairEvidence) { e.atomicSupportRoleTransition = false }},
		{"no measured record headroom", func(e *planeRepairEvidence) { e.interpretationBounds.recordVisits-- }},
		{"no measured byte headroom", func(e *planeRepairEvidence) { e.interpretationBounds.serializedBytes-- }},
		{"resource inventory incomplete", func(e *planeRepairEvidence) {
			e.interpretationResources = e.interpretationResources[:len(e.interpretationResources)-1]
		}},
		{"resource identity duplicated", func(e *planeRepairEvidence) {
			e.interpretationResources[1].pair = e.interpretationResources[0].pair
			e.interpretationResources[1].interpretation = e.interpretationResources[0].interpretation
		}},
		{"resource interpretation foreign", func(e *planeRepairEvidence) { e.interpretationResources[0].interpretation = "foreign" }},
		{"last use missing", func(e *planeRepairEvidence) { e.lastUses = e.lastUses[:2] }},
		{"last use unmatched", func(e *planeRepairEvidence) { e.lastUses[0].occurrences.matched = 0 }},
		{"last use not demonstrated", func(e *planeRepairEvidence) { e.lastUses[0].demonstrated = false }},
		{"last use duplicated", func(e *planeRepairEvidence) { e.lastUses[1].pair = e.lastUses[0].pair }},
		{"last use foreign pair", func(e *planeRepairEvidence) { e.lastUses[0].pair.subject.identity = "other" }},
		{"no three interpretations", func(e *planeRepairEvidence) { e.interpretations = e.interpretations[:2] }},
		{"unsafe remains executable", func(e *planeRepairEvidence) { e.interpretations[0].executable = true }},
		{"unsafe incorrectly qualified", func(e *planeRepairEvidence) { e.interpretations[0].qualified = true }},
		{"required interpretation unavailable", func(e *planeRepairEvidence) { e.interpretations[1].executable = false }},
		{"required interpretation unqualified", func(e *planeRepairEvidence) { e.interpretations[1].qualified = false }},
		{"interpretation not retained", func(e *planeRepairEvidence) { e.interpretations[1].retained = false }},
		{"interpretation profile absent", func(e *planeRepairEvidence) { e.interpretations[1].profile = "" }},
		{"interpretation role absent", func(e *planeRepairEvidence) { e.interpretations[1].role = "other" }},
		{"interpretation identity reused", func(e *planeRepairEvidence) { e.interpretations[2].profile = "older" }},
		{"extra interpretation unqualified", func(e *planeRepairEvidence) {
			e.interpretations = append(e.interpretations,
				repairInterpretationRoleObservation{role: "retained-audit", profile: "audit", retained: true, executable: true})
		}},
		{"extra interpretation role duplicated", func(e *planeRepairEvidence) {
			e.interpretations = append(e.interpretations,
				repairInterpretationRoleObservation{role: "repair-candidate", profile: "audit", retained: true, executable: true, qualified: true})
		}},
		{"blocked dependency", func(e *planeRepairEvidence) { e.dependencies[0].dischargedByLawfulEvidence = false }},
		{"wrong owner", func(e *planeRepairEvidence) { e.observedOwnerPlan.owner = "other" }},
		{"wrong release member", func(e *planeRepairEvidence) { e.releaseMembers[1].tuple.release = "other" }},
		{"broken root continuity", func(e *planeRepairEvidence) { e.rootHistory[0][0].CurrentACK = []uint32{0} }},
		{"discontinuous root history", func(e *planeRepairEvidence) {
			e.rootHistory = append(e.rootHistory, [2]RootTransitionProgress{x73RepairProgress(RootFenceClearConvergence), x73RepairProgress(RootFenceTerminal)})
		}},
		{"local root unavailable", func(e *planeRepairEvidence) {
			e.localFenceReader.(*x73RepairRootReader).err = errors.New("root unavailable")
		}},
		{"meaning changed", func(e *planeRepairEvidence) {
			s := e.meanings.(*repairFixtureMeaningSupplier)
			for key := range s.byKey {
				if key.profile == "repaired" {
					s.byKey[key] = []byte("different")
					break
				}
			}
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			_, candidate := x73RepairFixture()
			tc.edit(&candidate.evidence)
			got, err := observePlaneRepair(ready, candidate, 8, 2)
			require.NoError(t, err)
			require.False(t, got.constructionComplete)
		})
	}
	// Round 57: a local root fence read fault of this node is never an
	// observed discontinuity; it keeps its class.
	_, faulted := x73RepairFixture()
	faulted.evidence.localFenceReader.(*x73RepairRootReader).err = r57Missing()
	_, err := observePlaneRepair(ready, faulted, 8, 2)
	requireR57NodeLocal(t, err, "repair local root fence read")
	_, err = observePlaneRepair(ready, &x73RepairSource{err: errors.New("unavailable")}, 8, 2)
	require.EqualError(t, err, "unavailable")
	var nilSource *x73RepairSource
	_, err = observePlaneRepair(ready, nilSource, 8, 2)
	require.ErrorIs(t, err, errRepairConstructionObservation)
	var nilMeanings *repairFixtureMeaningSupplier
	_, err = observeRepairMeanings(nilMeanings, []repairMeaningPair{{}}, 1)
	require.ErrorIs(t, err, errRepairConstructionObservation)
	_, err = observeIndependentRepairInventory(nilMeanings, nilMeanings, nil, nil, 1)
	require.ErrorIs(t, err, errRepairConstructionObservation)
	for _, tc := range []struct {
		name string
		edit func(*planeRepairEvidence)
	}{
		{"too many dependencies", func(e *planeRepairEvidence) {
			for len(e.dependencies) <= 8 {
				e.dependencies = append(e.dependencies, e.dependencies[0])
			}
		}},
		{"foreign prior", func(e *planeRepairEvidence) { e.prior = bytes.Repeat([]byte{9}, 32) }},
		{"invalid dependency", func(e *planeRepairEvidence) { e.dependencies[0].owner = "" }},
		{"duplicate dependency", func(e *planeRepairEvidence) { e.dependencies = append(e.dependencies, e.dependencies[0]) }},
		{"wrong repair action", func(e *planeRepairEvidence) { e.repairActionClass = "OTHER" }},
		{"unapproved repair field", func(e *planeRepairEvidence) { e.repairFields = append(e.repairFields, "holder-policy") }},
		{"duplicate repair field", func(e *planeRepairEvidence) { e.repairFields = append(e.repairFields, e.repairFields[0]) }},
		{"empty affected set", func(e *planeRepairEvidence) {
			e.expectedAffected, e.affected = []repairAffectedToken{}, []repairAffectedToken{}
		}},
		{"foreign affected set", func(e *planeRepairEvidence) { e.affected[0].token = "other" }},
		{"incomplete inventory", func(e *planeRepairEvidence) { e.inventory = e.inventory[:7] }},
		{"resource observation unavailable", func(e *planeRepairEvidence) { e.interpretationResources = nil }},
		{"duplicate release member", func(e *planeRepairEvidence) { e.releaseMembers[1] = e.releaseMembers[0] }},
		{"wrong release roster", func(e *planeRepairEvidence) { e.releaseRoster[1] = 7 }},
		{"root history incomplete", func(e *planeRepairEvidence) { e.completeRootHistory = false }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			_, candidate := x73RepairFixture()
			tc.edit(&candidate.evidence)
			got, readErr := observePlaneRepair(ready, candidate, 8, 2)
			require.ErrorIs(t, readErr, errRepairConstructionObservation)
			require.Zero(t, got)
		})
	}
	for _, edit := range []func(*networkPlaneObservation){
		func(r *networkPlaneObservation) { r.family = networkPlaneFamily },
		func(r *networkPlaneObservation) { r.mode = "NORMAL" },
		func(r *networkPlaneObservation) { r.canonical = false },
		func(r *networkPlaneObservation) { r.applied[0] = false },
		func(r *networkPlaneObservation) { r.releaseParent = nil },
	} {
		candidate := ready
		candidate.applied = append([]bool(nil), ready.applied...)
		candidate.acknowledged = append([]bool(nil), ready.acknowledged...)
		edit(&candidate)
		got, err := observePlaneRepair(candidate, source, 8, 2)
		require.ErrorIs(t, err, errRepairConstructionObservation)
		require.Zero(t, got)
	}
}
