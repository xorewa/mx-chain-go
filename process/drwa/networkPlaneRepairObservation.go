package drwa

import (
	"bytes"
	"reflect"

	"github.com/multiversx/mx-chain-core-go/core"
	"github.com/multiversx/mx-chain-core-go/core/check"
)

// repairDependencyObservation reports an already identified native/profile
// repair prerequisite. The original action owner supplies the exact action
// and phase, owner, target, funding and evidence; this observation only
// distinguishes a pending obligation from a necessary undischarged one.
// It creates no cancellation, continuation, or other execution permission.
type repairDependencyObservation struct {
	identity, actionClass, phase, owner, fixedTarget string // opaque report identities, not wire fields
	requiredForRepair, dischargedByLawfulEvidence    bool
}

// planeRepairEvidence is detached from the actual verified repair, root and
// inventory owners. Incomplete inventory, unsupported interpretation or
// unavailable release procedure is not proof of support. No field is a
// requester-controlled permission, wire item, or ready ACK.
type repairLocalFenceObservation struct {
	shard    uint32
	lineage  RootLineage
	expected RootAuthorityVersion
}

type repairInterpretationRoleObservation struct {
	role, profile                   string
	retained, executable, qualified bool
}

type repairLastUseObservation struct {
	pair         repairMeaningPair
	occurrences  repairReferenceObservation
	demonstrated bool
}

type repairAffectedPreservation struct {
	token                           string
	beforeLifecycle, afterLifecycle string
	fixedActionCompleted            bool
	beforeCEB, afterCEB             *cebBody
	beforeSupply, afterSupply       *supplyAccounting
	beforePosition, afterPosition   *initializedPositionState
}

// repairInterpretationResource binds one measured native projection to the
// exact required meaning and interpretation that keeps it serviceable. A
// detached byte count without this identity cannot establish D08 headroom.
type repairInterpretationResource struct {
	pair           repairMeaningPair
	interpretation string
	view           *currentLocalView
}

type planeRepairEvidence struct {
	nativeProfileResolved, qualifiedRelease, qualifiedInventory bool
	actualDefect, jointTechnicalAuthority, fixedPlanBound       bool
	independentContainment, atomicSupportRoleTransition         bool
	repairActionClass                                           string
	repairFields                                                []string
	interpretations                                             []repairInterpretationRoleObservation
	interpretationResources                                     []repairInterpretationResource
	interpretationBounds                                        repairInterpretationObservationBounds
	lastUses                                                    []repairLastUseObservation
	prior, dependencyCommitment, headCommitment                 []byte
	dependencies                                                []repairDependencyObservation
	expectedInventory, inventory                                []repairCategoryInventory
	referenceMeanings, meanings                                 repairMeaningSupplier
	expectedAffected, affected                                  []repairAffectedToken
	preservation                                                []repairAffectedPreservation
	expectedOwnerPlan, observedOwnerPlan                        *repairOwnerPlanObservation
	releaseRoster                                               []uint32
	releaseTuple                                                repairReleaseTuple
	releaseMembers                                              []repairReleaseMemberObservation
	// Each pair is the same root transition at adjacent verified states, and
	// completeRootHistory proves the complete applicable DA/RA/NG history,
	// including affirmative proof of unaffected/absent roots.
	completeRootHistory bool
	rootHistory         [][2]RootTransitionProgress
	// Only the exact root references needed by actual required local
	// repair steps. The owner establishes completeness. A root fence
	// unaffected by repair may remain active and is never cleared here.
	localFences      []repairLocalFenceObservation
	localFenceReader RootLocalEffectivityReader
}

type planeRepairEvidenceSource interface {
	// The exact readiness identity, target and parent are independently
	// resolved by this owner against the selected active/pending release and
	// assessed repair. An empty parent is an incomplete readiness observation.
	readVerifiedPlaneRepairEvidence(action, release, parent []byte) (planeRepairEvidence, error)
}

// The retained INITIAL report shape is an established interface. General
// repair diagnostics use a separate type so they cannot silently enlarge it.
type planeRepairObservation struct {
	readinessComplete, nativeProfileResolved, meaningsPreserved, rootContinuity, blockedDependency bool
	evidenceComplete                                                                               bool
	blocked                                                                                        []repairDependencyObservation
}

type planeRepairConstructionObservation struct {
	readinessComplete, nativeProfileResolved, meaningsPreserved, rootContinuity, blockedDependency         bool
	affectedSetComplete, businessPreserved, authorityComplete, releaseMembersComplete, containmentComplete bool
	measuredHeadroom, threeInterpretations, lastUseComplete, lawfulExitConstruction                        bool
	// A diagnostic conjunction only. Actual supported release acceptance,
	// NG authorization, native class admission, and plane writer remain
	// separate mandatory gates. Never use this as consensus permission.
	constructionComplete bool
	blocked              []repairDependencyObservation
}

// Network-plane observation is diagnostic. Neither an applied bit nor an
// all-ACK result grants admission, checks retained-path trust, authorizes a
// release, or substitutes for the native protected-head writer.
type networkPlaneObservation struct {
	family, mode                                         string
	action, release, prior, dependencies, headCommitment []byte
	submitted, canonical, allACK                         bool
	applied, acknowledged                                []bool // execution-shard index; never metachain
	releaseParent                                        []byte
}

// The only currently established source is the original native INITIAL
// history owner. Entry 276 does not authorize a release readiness transition,
// and a verified genesis release is not a qualified repair release.
type nativeInitialPlaneRepairEvidenceSource struct {
	owner  *FinalityImport
	header *HeaderTimeContext
}

var _ planeRepairEvidenceSource = (*nativeInitialPlaneRepairEvidenceSource)(nil)

// INITIAL has no readiness action or release parent. A nonempty release
// identity must name the actual immutable genesis release from the exact
// native history read. Absence of a pending record alone is not sufficient.
func (s *nativeInitialPlaneRepairEvidenceSource) readVerifiedPlaneRepairEvidence(action, release, parent []byte) (planeRepairEvidence, error) {
	var none planeRepairEvidence
	if s == nil || s.owner == nil || s.header == nil ||
		len(action) != 0 || len(parent) != 0 || len(release) != 32 {
		return none, errRepairConstructionObservation
	}
	actual, err := s.owner.readNativeInitialMinimum(s.header)
	if err != nil {
		return none, err
	}
	if !bytes.Equal(release, actual.releaseDigest[:]) {
		return none, errRepairConstructionObservation
	}
	// The existing factory-bound profile source also checks its live
	// installation invalidation latch (including other plane owners).
	// A direct native data read must not bypass that binding.
	profile, ok := s.owner.args.Source.(NativeActiveProfileCommitmentSource)
	if !ok || check.IfNil(profile) {
		return none, ErrFinalityImport
	}
	digest, err := profile.ReadVerifiedActiveProfileDigestAt(s.header)
	if err != nil {
		return none, err
	}
	if digest != actual.profileDigest {
		return none, ErrFinalityImport
	}
	// No repair is observed. INITIAL does not prove absence of retained
	// programme records, the D08 inventory, a supported new interpretation,
	// last use, repair dependencies, or root transition continuity.
	return planeRepairEvidence{nativeProfileResolved: true}, nil
}

// observeNativeInitialPlaneRepair binds the receiving interface to the same
// native importer and evaluated-header context as the existing profile read.
// No caller-supplied inventory, state root or meaning supplier is installed.
func (f *FinalityImport) observeNativeInitialPlaneRepair(header *HeaderTimeContext, readiness networkPlaneObservation, maxVisits uint64, shards uint32) (planeRepairObservation, error) {
	result, err := observePlaneRepair(readiness, &nativeInitialPlaneRepairEvidenceSource{owner: f, header: header}, maxVisits, shards)
	if err != nil {
		return planeRepairObservation{}, err
	}
	return planeRepairObservation{nativeProfileResolved: result.nativeProfileResolved}, nil
}

// Repair diagnostics consume an authenticated native source. The INITIAL
// source remains deliberately narrow; the general path requires the approved
// active/pending representation and authenticated D04/D08 producers. The
// resulting conjunction is evidence only and grants no readiness credit.
func observePlaneRepair(readiness networkPlaneObservation, source planeRepairEvidenceSource, maxVisits uint64, shards uint32) (planeRepairConstructionObservation, error) {
	var none planeRepairConstructionObservation
	if check.IfNilReflect(source) || maxVisits == 0 || shards == 0 ||
		len(readiness.release) != 32 {
		return none, errRepairConstructionObservation
	}
	// The original INITIAL source is deliberately data-only and has no
	// readiness action. Keep that narrow contract distinct from the general
	// D04/D08 repair path below.
	if readiness.family == "" {
		if readiness.mode != "" || readiness.submitted || readiness.canonical || readiness.allACK ||
			len(readiness.prior) != 0 || len(readiness.dependencies) != 0 || len(readiness.headCommitment) != 0 ||
			len(readiness.applied) != 0 || len(readiness.acknowledged) != 0 {
			return none, errRepairConstructionObservation
		}
		e, err := source.readVerifiedPlaneRepairEvidence(bytes.Clone(readiness.action), bytes.Clone(readiness.release), bytes.Clone(readiness.releaseParent))
		if err != nil {
			return none, err
		}
		return planeRepairConstructionObservation{nativeProfileResolved: e.nativeProfileResolved}, nil
	}
	if readiness.family != networkReleaseFamily || readiness.mode != "FAIL_SAFE" ||
		!readiness.submitted || !readiness.canonical || !readiness.allACK ||
		len(readiness.action) != 32 || len(readiness.prior) != 32 || len(readiness.dependencies) != 32 ||
		len(readiness.headCommitment) != 32 || len(readiness.releaseParent) != 32 ||
		len(readiness.applied) != int(shards) || len(readiness.acknowledged) != int(shards) ||
		!allRepairMembers(readiness.applied) || !allRepairMembers(readiness.acknowledged) {
		return none, errRepairConstructionObservation
	}
	e, err := source.readVerifiedPlaneRepairEvidence(bytes.Clone(readiness.action), bytes.Clone(readiness.release), bytes.Clone(readiness.releaseParent))
	if err != nil {
		return none, err
	}
	if !bytes.Equal(e.prior, readiness.prior) || !bytes.Equal(e.dependencyCommitment, readiness.dependencies) ||
		!bytes.Equal(e.headCommitment, readiness.headCommitment) {
		return none, errRepairConstructionObservation
	}
	result := planeRepairConstructionObservation{
		readinessComplete:     true,
		nativeProfileResolved: e.nativeProfileResolved,
		containmentComplete:   e.independentContainment,
	}
	result.threeInterpretations = observeRepairInterpretations(e.interpretations)
	if !observeRepairScope(e.repairActionClass, readiness.mode, e.repairFields) {
		return none, errRepairConstructionObservation
	}
	if len(e.dependencies) > int(maxVisits) {
		return none, errRepairConstructionObservation
	}
	dependencyIDs := make(map[string]struct{}, len(e.dependencies))
	for _, dependency := range e.dependencies {
		if dependency.identity == "" || dependency.actionClass == "" || dependency.phase == "" ||
			dependency.owner == "" || dependency.fixedTarget == "" {
			return none, errRepairConstructionObservation
		}
		if _, duplicate := dependencyIDs[dependency.identity]; duplicate {
			return none, errRepairConstructionObservation
		}
		dependencyIDs[dependency.identity] = struct{}{}
		if dependency.requiredForRepair && !dependency.dischargedByLawfulEvidence {
			result.blockedDependency = true
			result.blocked = append(result.blocked, dependency)
		}
	}
	affected, err := observeRepairAffectedSet(e.expectedAffected, e.affected, maxVisits)
	if err != nil || len(affected) == 0 {
		return none, errRepairConstructionObservation
	}
	result.affectedSetComplete = true
	result.businessPreserved = observeRepairAffectedPreservation(affected, e.preservation)
	inventory, err := observeIndependentRepairInventory(e.referenceMeanings, e.meanings,
		e.expectedInventory, e.inventory, maxVisits)
	if err != nil || len(inventory.meanings) == 0 {
		return none, errRepairConstructionObservation
	}
	result.meaningsPreserved = true
	for _, meaning := range inventory.meanings {
		if !meaning.equal {
			result.meaningsPreserved = false
		}
	}
	result.lastUseComplete = observeRepairLastUses(inventory.meanings, e.lastUses)
	resourceViews, resourcesBound := observeRepairInterpretationResources(inventory.meanings, e.interpretations,
		e.interpretationResources, e.interpretationBounds)
	_, resources, resourceErr := reportRepairInterpretationObservations(resourceViews, e.interpretationBounds)
	if resourceErr != nil {
		return none, errRepairConstructionObservation
	}
	usedBytes := resources.keyBytes + resources.materialBytes
	result.measuredHeadroom = resourcesBound &&
		e.interpretationBounds.recordVisits > resources.recordVisits &&
		e.interpretationBounds.serializedBytes > usedBytes
	owner := compareRepairOwnerPlan(e.expectedOwnerPlan, e.observedOwnerPlan)
	result.authorityComplete = e.actualDefect && e.jointTechnicalAuthority && e.fixedPlanBound &&
		owner.owner && owner.fence && owner.plan
	if !exactRepairReleaseRoster(e.releaseRoster, shards) {
		return none, errRepairConstructionObservation
	}
	members, err := compareRepairReleaseMembers(e.releaseRoster, e.releaseTuple, e.releaseMembers, maxVisits)
	if err != nil {
		return none, err
	}
	result.releaseMembersComplete = len(members) == len(e.releaseRoster)
	for _, member := range members {
		if !member.present || !member.release || !member.networkProfileParserSet || !member.gasProfile || !member.schemaProfileHashes {
			result.releaseMembersComplete = false
		}
	}
	if !e.completeRootHistory || len(e.rootHistory) == 0 || len(e.localFences) > 0 && check.IfNil(e.localFenceReader) {
		return none, errRepairConstructionObservation
	}
	result.rootContinuity = true
	if e.rootHistory[0][0].Phase != RootFenceDisseminating ||
		e.rootHistory[len(e.rootHistory)-1][1].Phase != RootFenceTerminal {
		result.rootContinuity = false
	}
	for i, pair := range e.rootHistory {
		if ValidateAdjacentRootProgress(pair[0], pair[1]) != nil {
			result.rootContinuity = false
		}
		if i > 0 && !reflect.DeepEqual(e.rootHistory[i-1][1], pair[0]) {
			result.rootContinuity = false
		}
	}
	for _, fence := range e.localFences {
		if err := VerifyLocalRootFence(e.localFenceReader, fence.shard, fence.lineage, fence.expected); err != nil {
			// A read fault of this node is never an observed discontinuity.
			if !deterministicCause(err) {
				return none, err
			}
			result.rootContinuity = false
		}
	}
	result.lawfulExitConstruction = result.readinessComplete && result.nativeProfileResolved && e.qualifiedRelease && e.qualifiedInventory &&
		result.meaningsPreserved && result.rootContinuity && !result.blockedDependency && result.affectedSetComplete && result.businessPreserved &&
		result.authorityComplete && result.releaseMembersComplete && result.containmentComplete && result.measuredHeadroom &&
		result.threeInterpretations && result.lastUseComplete && e.atomicSupportRoleTransition
	result.constructionComplete = result.lawfulExitConstruction
	return result, nil
}

func observeRepairAffectedPreservation(affected []repairAffectedExpectation, observed []repairAffectedPreservation) bool {
	if len(affected) == 0 || len(observed) != len(affected) {
		return false
	}
	available := make(map[string]repairAffectedPreservation, len(observed))
	for _, item := range observed {
		if item.token == "" || available[item.token].token != "" || item.beforeCEB == nil || item.afterCEB == nil ||
			!bytes.Equal(item.beforeCEB.token, []byte(item.token)) || !bytes.Equal(item.afterCEB.token, []byte(item.token)) {
			return false
		}
		business, err := observeRepairCEBBusiness(item.beforeCEB, item.afterCEB)
		if err != nil || !business.identity || !business.holder || !business.authorities || !business.cap ||
			!business.transfer || !business.closure || !business.capabilities || !business.administration || !business.supply {
			return false
		}
		supply := compareRepairSupplyAccounting(item.beforeSupply, item.afterSupply)
		position := reportRepairPosition(item.beforePosition, item.afterPosition)
		if !supply.cumulativeIssued || !supply.liveSupply || !supply.nextSupplyNonce ||
			!position.token || !position.family || !position.quantity {
			return false
		}
		available[item.token] = item
	}
	for _, item := range affected {
		got, exists := available[item.token]
		if !exists || got.beforeLifecycle != item.source || got.afterLifecycle != item.state.closedLifecycle ||
			item.state.finishFixedActionFirst && !got.fixedActionCompleted {
			return false
		}
	}
	return true
}

func observeRepairScope(action, mode string, fields []string) bool {
	if action != "SAFETY_PROFILE_MIGRATION" || mode != "FAIL_SAFE" || len(fields) == 0 {
		return false
	}
	seen := make(map[string]struct{}, len(fields))
	for _, field := range fields {
		if _, duplicate := seen[field]; duplicate {
			return false
		}
		scope := expectedRepairScope(action, mode, field)
		if !scope.technicalClass || !scope.closedPlane || !scope.technicalField {
			return false
		}
		seen[field] = struct{}{}
	}
	return true
}

func observeRepairInterpretationResources(meanings []repairMeaningObservation, interpretations []repairInterpretationRoleObservation,
	observed []repairInterpretationResource, bounds repairInterpretationObservationBounds) ([]*currentLocalView, bool) {
	type resourceIdentity struct {
		pair    repairMeaningPair
		profile string
	}
	views := make([]*currentLocalView, 0, len(observed))
	for _, item := range observed {
		if item.view == nil {
			return nil, false
		}
		views = append(views, item.view)
	}
	if len(meanings) == 0 || len(interpretations) < 3 || len(observed) != 2*len(meanings) {
		return views, false
	}
	profiles := make(map[string]struct{}, len(interpretations))
	for _, item := range interpretations {
		profiles[item.profile] = struct{}{}
	}
	required := make(map[resourceIdentity]struct{}, 2*len(meanings))
	for _, meaning := range meanings {
		if _, ok := profiles[meaning.pair.original]; !ok {
			return views, false
		}
		if _, ok := profiles[meaning.pair.candidate]; !ok {
			return views, false
		}
		required[resourceIdentity{meaning.pair, meaning.pair.original}] = struct{}{}
		required[resourceIdentity{meaning.pair, meaning.pair.candidate}] = struct{}{}
	}
	for _, item := range observed {
		key := resourceIdentity{item.pair, item.interpretation}
		if _, exists := required[key]; !exists {
			return views, false
		}
		delete(required, key)
	}
	if len(required) != 0 || bounds.recordVisits == 0 || bounds.serializedBytes == 0 {
		return views, false
	}
	return views, true
}

func exactRepairReleaseRoster(roster []uint32, shards uint32) bool {
	if len(roster) != int(shards)+1 {
		return false
	}
	seen := make(map[uint32]struct{}, len(roster))
	for _, shard := range roster {
		if _, duplicate := seen[shard]; duplicate || shard != core.MetachainShardId && shard >= shards {
			return false
		}
		seen[shard] = struct{}{}
	}
	if _, ok := seen[core.MetachainShardId]; !ok {
		return false
	}
	for shard := uint32(0); shard < shards; shard++ {
		if _, ok := seen[shard]; !ok {
			return false
		}
	}
	return true
}

func observeRepairLastUses(meanings []repairMeaningObservation, observed []repairLastUseObservation) bool {
	if len(meanings) == 0 || len(observed) != len(meanings) {
		return false
	}
	available := make(map[repairMeaningPair]repairLastUseObservation, len(observed))
	for _, item := range observed {
		if _, duplicate := available[item.pair]; duplicate || !item.demonstrated ||
			item.occurrences.original <= 0 || item.occurrences.original != item.occurrences.supplied ||
			item.occurrences.original != item.occurrences.matched {
			return false
		}
		available[item.pair] = item
	}
	for _, meaning := range meanings {
		if _, exists := available[meaning.pair]; !exists {
			return false
		}
	}
	return true
}

// observeRepairInterpretations proves the D04/D08 scenario dimensions, not a
// parser-slot count. The unsafe active meaning remains retained but cannot be
// executable; the unaffected older and repaired meanings must both be retained,
// qualified and executable under distinct interpretation identities.
func observeRepairInterpretations(observed []repairInterpretationRoleObservation) bool {
	if len(observed) < 3 {
		return false
	}
	required := map[string]struct{}{
		"unsafe-active": {}, "unaffected-required": {}, "repair-candidate": {},
	}
	profiles := make(map[string]struct{}, len(observed))
	roles := make(map[string]struct{}, len(observed))
	for _, item := range observed {
		if item.role == "" || item.profile == "" || !item.retained {
			return false
		}
		if _, duplicate := roles[item.role]; duplicate {
			return false
		}
		roles[item.role] = struct{}{}
		if _, duplicate := profiles[item.profile]; duplicate {
			return false
		}
		profiles[item.profile] = struct{}{}
		switch item.role {
		case "unsafe-active":
			delete(required, item.role)
			if item.executable || item.qualified {
				return false
			}
		case "unaffected-required", "repair-candidate":
			delete(required, item.role)
			if !item.executable || !item.qualified {
				return false
			}
		default: // another inventoried support role, never an implied count slot
			if !item.executable || !item.qualified {
				return false
			}
		}
	}
	return len(required) == 0
}

func allRepairMembers(values []bool) bool {
	for _, value := range values {
		if !value {
			return false
		}
	}
	return true
}
