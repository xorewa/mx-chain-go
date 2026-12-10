package drwa

import (
	"bytes"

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

type planeRepairEvidence struct {
	nativeProfileResolved, qualifiedRelease, qualifiedInventory bool
	dependencies                                                []repairDependencyObservation
	inventory                                                   []repairCategoryInventory
	meanings                                                    repairMeaningSupplier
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

type planeRepairObservation struct {
	readinessComplete, nativeProfileResolved, meaningsPreserved, rootContinuity, blockedDependency bool
	// A diagnostic conjunction only. Actual supported release acceptance,
	// NG authorization, native class admission, and plane writer remain
	// separate mandatory gates. Never use this as consensus permission.
	evidenceComplete bool
	blocked          []repairDependencyObservation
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
	return observePlaneRepair(readiness, &nativeInitialPlaneRepairEvidenceSource{owner: f, header: header}, maxVisits, shards)
}

// INITIAL-only diagnostic. The general repair path requires the approved
// active/pending representation and authenticated D08 producers; it cannot be
// supplied by the independent test oracle. No readiness credit is possible.
func observePlaneRepair(readiness networkPlaneObservation, source planeRepairEvidenceSource, maxVisits uint64, shards uint32) (planeRepairObservation, error) {
	var none planeRepairObservation
	if source == nil || maxVisits == 0 || shards == 0 ||
		readiness.family != "" || readiness.mode != "" || readiness.submitted || readiness.canonical || readiness.allACK ||
		len(readiness.prior) != 0 || len(readiness.dependencies) != 0 || len(readiness.headCommitment) != 0 ||
		len(readiness.applied) != 0 || len(readiness.acknowledged) != 0 {
		return none, errRepairConstructionObservation
	}
	e, err := source.readVerifiedPlaneRepairEvidence(bytes.Clone(readiness.action), bytes.Clone(readiness.release), bytes.Clone(readiness.releaseParent))
	if err != nil {
		return none, err
	}
	// Even an owner-bound INITIAL profile is not a D08 repair inventory or
	// meaning comparison. Do not consume unavailable inventory as empty.
	return planeRepairObservation{nativeProfileResolved: e.nativeProfileResolved}, nil
}
