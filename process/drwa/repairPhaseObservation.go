package drwa

import "github.com/multiversx/mx-chain-core-go/core"

// repairPhaseEvidence describes separate expected observations (Part A 11142,
// 773–784, 7204–7248). These labels are diagnostics, not wire fields or
// permission checks. No observation here authenticates a native proof.
func repairPhaseEvidence(phase string) ([]string, error) {
	switch phase {
	case "SAFETY_PROFILE_MIGRATION":
		return []string{"actual defect and affected membership", "declared compatibility edge",
			"joint technical authority", "exact proposer, approvers, notice and cancellation",
			"current owner and fence", "fixed action plan",
			"protected business and terminal meanings", "closed convergence"}, nil
	case "FAIL_SAFE exit":
		return []string{"qualified native release", "network governance authorization",
			"resolved native/profile repair", "all required meanings retained",
			"distinguish serviceable unrelated pending effects",
			"exact release tuple and every shard plus metachain ACK",
			"atomic support-role transition"}, nil
	case "closed continuation":
		return []string{"original source class and outcome", "original predecessor and action owner",
			"single-use entitlement", "current scoped authority", "current epoch",
			"convergence", "NORMAL", "restrictions"}, nil
	default:
		return nil, errRepairConstructionObservation
	}
}

// repairOwnerPlanObservation compares already-observed identities, not
// signatures or authorizations (Part A 11142, 11901–11902). The actual
// governance/fence/plan suppliers remain accountable for their provenance.
type repairOwnerPlanObservation struct {
	owner, fence, plan string
}

type repairOwnerPlanComparison struct {
	owner, fence, plan bool
}

func compareRepairOwnerPlan(expected, observed *repairOwnerPlanObservation) repairOwnerPlanComparison {
	if expected == nil || observed == nil {
		return repairOwnerPlanComparison{}
	}
	return repairOwnerPlanComparison{
		owner: expected.owner != "" && expected.owner == observed.owner,
		fence: expected.fence != "" && expected.fence == observed.fence,
		plan:  expected.plan != "" && expected.plan == observed.plan,
	}
}

// repairContinuationObservation is a detached projection of an independently
// observed continuation (Part A 7240–7248). Absence is not equality. Consumed
// is an observation of the single-use entitlement, not a grant to use it.
type repairContinuationObservation struct {
	sourceClass, outcome, predecessor, actionOwner, entitlement string
	consumed                                                    bool
}

type repairContinuationComparison struct {
	sourceClass, outcome, predecessor, actionOwner, entitlement, consumption bool
}

func compareRepairContinuation(expected, observed *repairContinuationObservation) repairContinuationComparison {
	if expected == nil || observed == nil {
		return repairContinuationComparison{}
	}
	return repairContinuationComparison{
		sourceClass: expected.sourceClass != "" && expected.sourceClass == observed.sourceClass,
		outcome:     expected.outcome != "" && expected.outcome == observed.outcome,
		predecessor: expected.predecessor != "" && expected.predecessor == observed.predecessor,
		actionOwner: expected.actionOwner != "" && expected.actionOwner == observed.actionOwner,
		entitlement: expected.entitlement != "" && expected.entitlement == observed.entitlement,
		consumption: expected.entitlement != "" && expected.entitlement == observed.entitlement && expected.consumed == observed.consumed,
	}
}

// repairReleaseTuple holds separately observed, already-decoded identities;
// it defines no new codec, schema or authority. The later native supplier
// owns authentication and canonical decoding of DRWAReleaseReadyAck.
type repairReleaseTuple struct {
	release, networkProfileParserSet, gasProfile, schemaProfileHashes string
}

type repairReleaseMemberObservation struct {
	shard uint32
	tuple repairReleaseTuple
}

type repairReleaseMemberComparison struct {
	shard                                                                      uint32
	present, release, networkProfileParserSet, gasProfile, schemaProfileHashes bool
}

// compareRepairReleaseMembers compares the independent roster/tuple with the
// observed member projections (Part A 773–784). The caller gives the measured
// diagnostic walk limit; it is not a network support bound. The roster is
// supplied by the independent topology observer, including metachain.
// No aggregate readiness bit, authority, or transition is returned.
func compareRepairReleaseMembers(expected []uint32, tuple repairReleaseTuple, observed []repairReleaseMemberObservation, maximum uint64) ([]repairReleaseMemberComparison, error) {
	if len(expected) == 0 || observed == nil || uint64(len(expected)) > maximum || uint64(len(observed)) > maximum {
		return nil, errRepairConstructionObservation
	}
	if tuple.release == "" || tuple.networkProfileParserSet == "" || tuple.gasProfile == "" || tuple.schemaProfileHashes == "" {
		return nil, errRepairConstructionObservation
	}
	members := make(map[uint32]repairReleaseTuple, len(observed))
	for _, item := range observed {
		if _, exists := members[item.shard]; exists {
			return nil, errRepairConstructionObservation
		}
		members[item.shard] = item.tuple
	}
	out := make([]repairReleaseMemberComparison, 0, len(expected))
	seen := make(map[uint32]struct{}, len(expected))
	for _, shard := range expected {
		if _, exists := seen[shard]; exists {
			return nil, errRepairConstructionObservation
		}
		seen[shard] = struct{}{}
		actual, present := members[shard]
		delete(members, shard)
		out = append(out, repairReleaseMemberComparison{
			shard: shard, present: present,
			release:                 present && tuple.release == actual.release,
			networkProfileParserSet: present && tuple.networkProfileParserSet == actual.networkProfileParserSet,
			gasProfile:              present && tuple.gasProfile == actual.gasProfile,
			schemaProfileHashes:     present && tuple.schemaProfileHashes == actual.schemaProfileHashes,
		})
	}
	_, metaExpected := seen[core.MetachainShardId]
	if len(members) != 0 || !metaExpected {
		return nil, errRepairConstructionObservation
	}
	return out, nil
}

// repairAvailabilityExpectation records the disclosure obligation, never a
// support promise or admission. Under Part A 7195–7203 and 11169, absence of
// a demonstrated lawful exit preserving every required meaning affects the
// entire plane. A demonstrated exit still requires competent acceptance.
func repairAvailabilityExpectation(lawfulExitDemonstrated, requiredMeaningsPreserved bool) string {
	if !lawfulExitDemonstrated || !requiredMeaningsPreserved {
		return "NORMAL unavailable plane-wide"
	}
	return "competent support acceptance still required"
}
