package core

import (
	"strings"
	"testing"

	"github.com/stretchr/testify/require"
)

// A declaration reference can establish documentary existence, but never
// behavioral qualification by itself. Preserve the inventory reference
// instead of inventing an alternative behavioral receipt.
type qualSP268EvidenceReferenceKind string

const (
	qualSP268DocumentaryReference qualSP268EvidenceReferenceKind = "documentary_only"
	qualSP268CandidateReference   qualSP268EvidenceReferenceKind = "behavioral_candidate_unreviewed"
	qualSP268InvalidReference     qualSP268EvidenceReferenceKind = "invalid_reference"
)

func qualSP268ReferenceKind(reference string) qualSP268EvidenceReferenceKind {
	parts := strings.SplitN(reference, ":", 2)
	if len(parts) != 2 || parts[0] == "" || !strings.HasPrefix(parts[1], "Test") || len(parts[1]) <= len("Test") {
		return qualSP268InvalidReference
	}
	switch parts[1] {
	case "TestQualSP268ReachabilityInventory",
		"TestQualSP268ReachabilitySentinelFaults",
		"TestQualSP268OccurrenceComparisonNeutralFixture",
		"TestQualSP268PinnedOccurrenceNeutralFixture",
		"TestQualSP268OccurrenceCollectorNeutralFixture",
		"TestQualSP268PinLayerManifestNeutralFixture",
		"TestQualSP268EvidenceReferenceNeutralFixture":
		return qualSP268DocumentaryReference
	default:
		// A different test name is only a candidate; actual identity, outcome,
		// pre/post state and independent receipt still require review.
		return qualSP268CandidateReference
	}
}

func qualSP268ReferenceCensus(rows []qualSP268Row) map[qualSP268EvidenceReferenceKind]int {
	result := make(map[qualSP268EvidenceReferenceKind]int)
	for _, row := range rows {
		result[qualSP268ReferenceKind(row.Test)]++
	}
	return result
}

func TestQualSP268EvidenceReferenceNeutralFixture(t *testing.T) {
	rows := []qualSP268Row{
		{Test: "fixture:TestQualSP268ReachabilityInventory"},
		{Test: "fixture:TestQualSP268ReachabilitySentinelFaults"},
		{Test: "fixture:TestPaperReadback"},
		{Test: ""},
		{Test: "fixture:Test"},
	}
	require.Equal(t, map[qualSP268EvidenceReferenceKind]int{
		qualSP268DocumentaryReference: 2,
		qualSP268CandidateReference:   1,
		qualSP268InvalidReference:     2,
	}, qualSP268ReferenceCensus(rows))
	require.Equal(t, qualSP268DocumentaryReference, qualSP268ReferenceKind("fixture:TestQualSP268PinnedOccurrenceNeutralFixture"))
	require.Equal(t, qualSP268DocumentaryReference, qualSP268ReferenceKind("fixture:TestQualSP268OccurrenceCollectorNeutralFixture"))
	require.Equal(t, qualSP268InvalidReference, qualSP268ReferenceKind(":TestPaper"))
	require.Equal(t, qualSP268InvalidReference, qualSP268ReferenceKind("fixture:Paper"))
}
