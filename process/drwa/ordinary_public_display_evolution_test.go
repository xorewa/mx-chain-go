package drwa

import (
	"testing"

	"github.com/stretchr/testify/require"
)

// Detached editorial report catalogue; declared comparisons concern only the
// representation of ordinary display fields, not any release or runtime use.
func TestOrdinaryM8PublicDisplayRevision(t *testing.T) {
	ref := func(id string, version uint64) M8PublicReference {
		return M8PublicReference{ID: id, Version: version}
	}
	field := func(id string, typ M8PublicTypeDescriptor) M8PublicFieldDescriptor {
		return M8PublicFieldDescriptor{ID: id, Type: typ, MaximumCount: 1,
			MaximumValueBytes: 16, MaximumFieldBytes: 16, MutationClass: 1, FreezeAnchor: 3}
	}
	schema := func(id string, version uint64, fields ...M8PublicFieldDescriptor) M8PublicSchemaDescriptor {
		return M8PublicSchemaDescriptor{Identity: ref(id, version), ConstructionID: "DISPLAY",
			ConstructionKind: 4, MaximumEncodedBytes: 128, Fields: fields}
	}
	ready := field("ready", M8PublicTypeDescriptor{Kind: 3, CodecID: "BOOL"})
	width := field("edition", M8PublicTypeDescriptor{Kind: 4, CodecID: "FIXED", SemanticTypeID: "EDITION", WidthBytes: 4})
	wide := width
	wide.Type.WidthBytes = 8
	nested := func(v uint64) M8PublicFieldDescriptor {
		r := ref("DETAIL", v)
		return field("detail", M8PublicTypeDescriptor{Kind: 5, CodecID: "NESTED", Reference: &r})
	}
	d := M8PublicMemberDeclaration{Data: M8StaticPublicData{
		Registry: ref("REGISTRY", 1), Catalogue: ref("CATALOGUE", 1),
		Schemas: []M8PublicSchemaDescriptor{
			schema("DETAIL", 1, ready), schema("DETAIL", 2, ready),
			schema("SUMMARY", 1, nested(1), width), schema("SUMMARY", 2, nested(2), width),
			schema("SUMMARY", 3, nested(2), wide),
		},
		Constructions: []M8PublicConstructionDescriptor{{ID: "DISPLAY", Kind: 4, NativeContractID: "EDITORIAL-FIXTURE",
			ProducerSymbols: []string{"fixture.author"}, ConsumerSymbols: []string{"fixture.reader"}}},
		Codecs: []M8PublicCodecDescriptor{
			{ID: "BOOL", NativeContractID: "BOOLEAN-FIXTURE", OwnerSymbols: []string{"fixture.bool"}},
			{ID: "FIXED", NativeContractID: "EDITION-FIXTURE", OwnerSymbols: []string{"fixture.fixed"}},
			{ID: "NESTED", NativeContractID: "REPORT-FIXTURE", OwnerSymbols: []string{"fixture.nested"}},
		},
		CompatibilityEdges: []M8PublicCompatibilityDescriptor{
			{From: ref("SUMMARY", 1), To: ref("SUMMARY", 2)},
			{From: ref("SUMMARY", 1), To: ref("SUMMARY", 3)},
		},
	}}
	bounds := M8PublicCatalogueConstructionBounds{M8PublicRegistryBounds: M8PublicRegistryBounds{
		M8StaticPublicBounds: M8StaticPublicBounds{
			RegistryBytes: 8192, CatalogueBytes: 8192, Schemas: 5, FieldsPerSchema: 2, EnumMembers: 1,
			CommitmentProfiles: 1, ReferenceProfiles: 1, CompatibilityEdges: 2, Constructions: 1, Codecs: 3,
			CatalogueRules: 1, SymbolsPerEntry: 1, IDBytes: 64, DescriptorBytes: 512, SymbolBytes: 64,
		}, DescriptorDepth: 2, DescriptorGraphNodes: 5,
	}, ParametersPerRule: 1, ParameterValueBytes: 16}
	material, err := BuildM8PublicMembers(d, bounds)
	require.NoError(t, err)
	snapshot, err := ReadM8PublicCatalogueDeclarations(material.Registry, material.Catalogue, bounds)
	require.NoError(t, err)
	require.Equal(t, d, snapshot)
	owner, err := ConstructM8PublicRegistry(material.Registry, material.Catalogue, bounds.M8PublicRegistryBounds)
	require.NoError(t, err)
	unchanged := owner.CompatibilityReadback(ref("SUMMARY", 1), ref("SUMMARY", 2))
	require.True(t, unchanged.Declared)
	require.True(t, unchanged.StructuralInclusion)
	newWidth := owner.CompatibilityReadback(ref("SUMMARY", 1), ref("SUMMARY", 3))
	require.True(t, newWidth.Declared)
	require.False(t, newWidth.StructuralInclusion)
	unlisted := owner.CompatibilityReadback(ref("SUMMARY", 2), ref("SUMMARY", 3))
	require.False(t, unlisted.Declared)
	require.False(t, unlisted.StructuralInclusion)
	for _, want := range d.Data.Schemas {
		got, ok := owner.SchemaReadback(want.Identity)
		require.True(t, ok)
		require.Equal(t, want, got.Schema)
	}
	// Editorial limits can independently omit an otherwise complete report.
	// Neither the source bytes nor the display schema are modified.
	compact := bounds.M8StaticPublicBounds
	compact.Schemas = 4
	small, err := ReadM8StaticPublicData(material.Registry, material.Catalogue, compact)
	require.Error(t, err)
	require.Empty(t, small)
	full, err := ReadM8StaticPublicData(material.Registry, material.Catalogue, bounds.M8StaticPublicBounds)
	require.NoError(t, err)
	require.Equal(t, d.Data, full)
}
