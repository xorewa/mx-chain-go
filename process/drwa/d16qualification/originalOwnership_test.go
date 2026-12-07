package d16qualification

import (
	"testing"

	"github.com/stretchr/testify/require"
)

// This is a test-only reporting fixture, not evidence of the current localnet.
// The relationship projection must not convert missing or nonzero counts into
// an observed empty class merely because an origin label is present.
func TestOriginalOwnershipClassesKeepsCountsAndRelationshipsDistinct(t *testing.T) {
	unknown := Count{Availability: "unknown", Reason: "not observed in fixture"}
	classes := Classes{Intents: unknown, CEBs: *valueCount(0), AuthorityVersions: unknown,
		ImmutableCreation: *valueCount(3), PendingWork: unknown, Restrictions: unknown,
		ACKs: unknown, Replay: unknown, ParserReferences: unknown, ContinuationEntitlements: unknown}
	origins := []OriginalOriginDisposition{
		{UnitKind: "fixture-report-a", ClassIDs: []string{"intents", "CEBs", "intents"}},
		{UnitKind: "fixture-report-b", ClassIDs: []string{"intents", "immutable_creation_properties"}},
		{UnitKind: "fixture-report-unused"},
	}
	got := OriginalOwnershipClasses(classes, origins)
	require.Len(t, got, 10)
	require.Equal(t, OriginalClassOwnership{ClassID: "intents", SourceKinds: []string{"fixture-report-a", "fixture-report-b"},
		Disposition: "unknown", Reason: unknown.Reason}, got[0])
	require.Equal(t, OriginalClassOwnership{ClassID: "CEBs", SourceKinds: []string{"fixture-report-a"},
		Disposition: "existing_native_empty_class_declaration"}, got[1])
	require.Equal(t, OriginalClassOwnership{ClassID: "immutable_creation_properties", SourceKinds: []string{"fixture-report-b"},
		Disposition: "unknown"}, got[3])
	for _, index := range []int{2, 4, 5, 6, 7, 8, 9} {
		require.Equal(t, "unknown", got[index].Disposition)
		require.Empty(t, got[index].SourceKinds)
		require.Equal(t, unknown.Reason, got[index].Reason)
	}
	require.Equal(t, unknown, classes.Intents)
	require.EqualValues(t, 3, *classes.ImmutableCreation.Count)
}
