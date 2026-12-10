package d16qualification

import (
	"encoding/json"
	"testing"

	"github.com/stretchr/testify/require"
)

// Detached count-only report values. These exercise the public representation,
// not native acquisition, authorization, qualification or path selection.
func TestQualFresh10InventoryReportDistinguishesEveryClass(t *testing.T) {
	zero, nonzero := uint64(0), uint64(7)
	absent, present := false, true
	observedZero := Count{Count: &zero, Present: &absent, Availability: "observed"}
	observedNonzero := Count{Count: &nonzero, Present: &present, Availability: "observed"}
	unavailable := Count{Availability: "unavailable", Reason: "fixture_source_not_supplied"}

	fields := []struct {
		name string
		get  func(*Classes) *Count
	}{
		{"intents", func(c *Classes) *Count { return &c.Intents }},
		{"CEBs", func(c *Classes) *Count { return &c.CEBs }},
		{"authority_versions_and_threshold_effectivity", func(c *Classes) *Count { return &c.AuthorityVersions }},
		{"immutable_creation_properties", func(c *Classes) *Count { return &c.ImmutableCreation }},
		{"pending_work", func(c *Classes) *Count { return &c.PendingWork }},
		{"restrictions", func(c *Classes) *Count { return &c.Restrictions }},
		{"ACKs", func(c *Classes) *Count { return &c.ACKs }},
		{"replay", func(c *Classes) *Count { return &c.Replay }},
		{"parser_references", func(c *Classes) *Count { return &c.ParserReferences }},
		{"continuation_entitlements", func(c *Classes) *Count { return &c.ContinuationEntitlements }},
	}
	var empty Classes
	for _, field := range fields {
		*field.get(&empty) = observedZero
	}
	require.True(t, allFreshClassesDeclared(empty))

	for _, field := range fields {
		t.Run(field.name, func(t *testing.T) {
			for _, tc := range []struct {
				name  string
				count Count
				wire  string
			}{
				{"source unavailable", unavailable, `{"count":null,"present":null,"availability":"unavailable","reason":"fixture_source_not_supplied"}`},
				{"records reported", observedNonzero, `{"count":7,"present":true,"availability":"observed"}`},
				{"observed empty", observedZero, `{"count":0,"present":false,"availability":"observed"}`},
			} {
				t.Run(tc.name, func(t *testing.T) {
					counts := empty
					*field.get(&counts) = tc.count
					report := FreshInventoryDisposition{Schema: FreshInventorySchema, Classes: counts, AllClassesDeclared: allFreshClassesDeclared(counts)}
					require.Equal(t, tc.name == "observed empty", report.AllClassesDeclared)
					wire, err := json.Marshal(report)
					require.NoError(t, err)
					var public struct {
						Classes            map[string]json.RawMessage `json:"classes"`
						AllClassesDeclared bool                       `json:"all_classes_declared"`
						Schema             string                     `json:"schema"`
					}
					require.NoError(t, json.Unmarshal(wire, &public))
					require.Len(t, public.Classes, 10)
					require.Equal(t, FreshInventorySchema, public.Schema)
					require.Equal(t, report.AllClassesDeclared, public.AllClassesDeclared)
					for _, other := range fields {
						expected := `{"count":0,"present":false,"availability":"observed"}`
						if other.name == field.name {
							expected = tc.wire
						}
						require.JSONEq(t, expected, string(public.Classes[other.name]), other.name)
					}
					var roundtrip FreshInventoryDisposition
					require.NoError(t, json.Unmarshal(wire, &roundtrip))
					require.Equal(t, report, roundtrip)
				})
			}
			require.True(t, allFreshClassesDeclared(empty))
		})
	}
}
