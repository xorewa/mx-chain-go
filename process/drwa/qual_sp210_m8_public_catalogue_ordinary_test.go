package drwa

import (
	"slices"
	"testing"

	"github.com/stretchr/testify/require"
)

// Ordinary metadata comparison uses only public candidate declarations.
// The compared schemas convey no authority, state, or admitted semantics.
func TestQualM8OrdinaryPublicCatalogueComparisons(t *testing.T) {
	ref := func(v uint64) M8PublicReference { return M8PublicReference{ID: "EXAMPLE", Version: v} }
	typ := M8PublicTypeDescriptor{Kind: 2, CodecID: "UINT", MinimumMagnitude: []byte{0}, MaximumMagnitude: []byte{255}}
	field := M8PublicFieldDescriptor{ID: "quantity", Type: typ, MinimumCount: 1, MaximumCount: 1, MaximumValueBytes: 8, MaximumFieldBytes: 8, MutationClass: 1, FreezeAnchor: 3}
	mk := func(v uint64, f M8PublicFieldDescriptor) M8PublicSchemaDescriptor {
		return M8PublicSchemaDescriptor{Identity: ref(v), ConstructionID: "EXAMPLE-CONSTRUCTION", ConstructionKind: 4, MaximumEncodedBytes: 64, Fields: []M8PublicFieldDescriptor{f}}
	}
	wider := field
	wider.Type.MaximumMagnitude = []byte{1, 0}
	optional := field
	optional.MinimumCount = 0
	other := field
	other.ID = "other"
	data := M8StaticPublicData{
		Registry:      M8PublicReference{ID: "EXAMPLE-REGISTRY", Version: 1},
		Catalogue:     M8PublicReference{ID: "EXAMPLE-CATALOGUE", Version: 1},
		Schemas:       []M8PublicSchemaDescriptor{mk(1, field), mk(2, wider), mk(3, optional), mk(4, other)},
		Constructions: []M8PublicConstructionDescriptor{{ID: "EXAMPLE-CONSTRUCTION", Kind: 4, NativeContractID: "EXAMPLE-CONTRACT", ProducerSymbols: []string{"fixture.producer"}, ConsumerSymbols: []string{"fixture.consumer"}}},
		Codecs:        []M8PublicCodecDescriptor{{ID: "UINT", NativeContractID: "EXAMPLE-UINT", OwnerSymbols: []string{"fixture.codec"}}},
		CompatibilityEdges: []M8PublicCompatibilityDescriptor{
			{From: ref(1), To: ref(2)}, {From: ref(1), To: ref(3)}, {From: ref(1), To: ref(4)},
			{From: ref(2), To: ref(1)}, {From: ref(3), To: ref(1)},
		},
	}
	bounds := M8PublicCatalogueConstructionBounds{M8PublicRegistryBounds: M8PublicRegistryBounds{
		M8StaticPublicBounds: M8StaticPublicBounds{RegistryBytes: 4096, CatalogueBytes: 4096, Schemas: 4, FieldsPerSchema: 1, EnumMembers: 1, CommitmentProfiles: 1, ReferenceProfiles: 1, CompatibilityEdges: 5, Constructions: 1, Codecs: 1, CatalogueRules: 1, SymbolsPerEntry: 1, IDBytes: 64, DescriptorBytes: 512, SymbolBytes: 64},
		DescriptorDepth:      1, DescriptorGraphNodes: 4,
	}, ParametersPerRule: 1, ParameterValueBytes: 16}
	built, err := BuildM8PublicMembers(M8PublicMemberDeclaration{Data: data}, bounds)
	require.NoError(t, err)
	owner, err := ConstructM8PublicRegistry(built.Registry, built.Catalogue, bounds.M8PublicRegistryBounds)
	require.NoError(t, err)
	for _, tc := range []struct {
		from, to uint64
		included bool
	}{
		{1, 2, true}, {1, 3, true}, {1, 4, false}, {2, 1, false}, {3, 1, false},
	} {
		actual := owner.CompatibilityReadback(ref(tc.from), ref(tc.to))
		require.True(t, actual.Declared)
		require.Equal(t, tc.included, actual.StructuralInclusion)
	}
	_, ok := owner.SchemaReadback(ref(5))
	require.False(t, ok)
	var absent *M8PublicRegistry
	_, ok = absent.SchemaReadback(ref(1))
	require.False(t, ok)
	require.False(t, absent.CompatibilityReadback(ref(1), ref(2)).Declared)
	// Exact same pair can be encountered again while comparing a shared
	// nested public descriptor graph. Memoization does not change meaning.
	memo := make(map[M8PublicCompatibilityDescriptor]bool)
	require.True(t, owner.includes(ref(1), ref(2), memo))
	require.True(t, owner.includes(ref(1), ref(2), memo))
	require.Equal(t, 1, len(memo))

	// The display report has a separate capacity for declared comparison
	// rows; the complete source has five and is retained without alteration.
	compact := bounds.M8StaticPublicBounds
	compact.CompatibilityEdges = 1
	_, err = ReadM8StaticPublicData(built.Registry, built.Catalogue, compact)
	require.Error(t, err)
	complete, err := ReadM8StaticPublicData(built.Registry, built.Catalogue, bounds.M8StaticPublicBounds)
	require.NoError(t, err)
	require.Equal(t, data, complete)

	// Routine catalogue-authoring incompleteness, not protected state or
	// security operations. Each case is an ordinary static declaration
	// whose competent source has not supplied all required metadata.
	for _, tc := range []struct {
		name string
		edit func(*M8PublicMemberDeclaration, *M8PublicCatalogueConstructionBounds)
	}{
		{"registry name unselected", func(d *M8PublicMemberDeclaration, _ *M8PublicCatalogueConstructionBounds) { d.Data.Registry.ID = "" }},
		{"construction source not supplied", func(d *M8PublicMemberDeclaration, _ *M8PublicCatalogueConstructionBounds) { d.Data.Constructions = nil }},
		{"codec source not supplied", func(d *M8PublicMemberDeclaration, _ *M8PublicCatalogueConstructionBounds) { d.Data.Codecs = nil }},
		{"source ordering not selected", func(d *M8PublicMemberDeclaration, _ *M8PublicCatalogueConstructionBounds) {
			d.Data.Schemas = slices.Clone(d.Data.Schemas)
			d.Data.Schemas[0], d.Data.Schemas[1] = d.Data.Schemas[1], d.Data.Schemas[0]
		}},
		{"edge target not supplied", func(d *M8PublicMemberDeclaration, _ *M8PublicCatalogueConstructionBounds) {
			d.Data.CompatibilityEdges = []M8PublicCompatibilityDescriptor{{From: ref(1), To: ref(8)}}
		}},
		{"catalogue count not supplied", func(d *M8PublicMemberDeclaration, _ *M8PublicCatalogueConstructionBounds) {
			d.Data.UninterpretedRuleRecords = 1
		}},
		{"independent bounds not selected", func(_ *M8PublicMemberDeclaration, b *M8PublicCatalogueConstructionBounds) { b.ParametersPerRule = 0 }},
		{"selected schema count smaller than declaration", func(_ *M8PublicMemberDeclaration, b *M8PublicCatalogueConstructionBounds) { b.Schemas = 1 }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			d := M8PublicMemberDeclaration{Data: data}
			b := bounds
			tc.edit(&d, &b)
			built, err := BuildM8PublicMembers(d, b)
			require.Error(t, err)
			require.Empty(t, built.Registry)
			require.Empty(t, built.Catalogue)
		})
	}
}

// Real candidate descriptors of ordinary enumeration/display values. An
// explicitly declared edge is not structural inclusion when a previously
// displayable member disappears or a new required field is introduced.
func TestQualM8OrdinaryPublicCatalogueEnumEvolution(t *testing.T) {
	ref := func(v uint64) M8PublicReference { return M8PublicReference{ID: "DISPLAY", Version: v} }
	field := M8PublicFieldDescriptor{ID: "category", Type: M8PublicTypeDescriptor{Kind: 1, CodecID: "CATEGORY", EnumIDs: []string{"A", "B"}},
		MinimumCount: 1, MaximumCount: 1, MaximumValueBytes: 8, MaximumFieldBytes: 8, MutationClass: 1, FreezeAnchor: 3}
	narrow := field
	narrow.Type.EnumIDs = []string{"A"}
	required := field
	required.ID = "label"
	mk := func(v uint64, fields ...M8PublicFieldDescriptor) M8PublicSchemaDescriptor {
		return M8PublicSchemaDescriptor{Identity: ref(v), ConstructionID: "DISPLAY-CONSTRUCTION", ConstructionKind: 4, MaximumEncodedBytes: 64, Fields: fields}
	}
	data := M8StaticPublicData{
		Registry: M8PublicReference{ID: "DISPLAY-REGISTRY", Version: 1}, Catalogue: M8PublicReference{ID: "DISPLAY-CATALOGUE", Version: 1},
		Schemas:            []M8PublicSchemaDescriptor{mk(1, field), mk(2, narrow), mk(3, field, required)},
		Constructions:      []M8PublicConstructionDescriptor{{ID: "DISPLAY-CONSTRUCTION", Kind: 4, NativeContractID: "DISPLAY-FIXTURE", ProducerSymbols: []string{"fixture.display"}, ConsumerSymbols: []string{"fixture.read"}}},
		Codecs:             []M8PublicCodecDescriptor{{ID: "CATEGORY", NativeContractID: "CATEGORY-FIXTURE", OwnerSymbols: []string{"fixture.category"}}},
		CompatibilityEdges: []M8PublicCompatibilityDescriptor{{From: ref(1), To: ref(2)}, {From: ref(1), To: ref(3)}, {From: ref(2), To: ref(1)}},
	}
	bounds := M8PublicCatalogueConstructionBounds{M8PublicRegistryBounds: M8PublicRegistryBounds{
		M8StaticPublicBounds: M8StaticPublicBounds{RegistryBytes: 4096, CatalogueBytes: 4096, Schemas: 3, FieldsPerSchema: 2, EnumMembers: 2, CommitmentProfiles: 1, ReferenceProfiles: 1, CompatibilityEdges: 3, Constructions: 1, Codecs: 1, CatalogueRules: 1, SymbolsPerEntry: 1, IDBytes: 64, DescriptorBytes: 512, SymbolBytes: 64},
		DescriptorDepth:      1, DescriptorGraphNodes: 3,
	}, ParametersPerRule: 1, ParameterValueBytes: 16}
	members, err := BuildM8PublicMembers(M8PublicMemberDeclaration{Data: data}, bounds)
	require.NoError(t, err)
	registry, err := ConstructM8PublicRegistry(members.Registry, members.Catalogue, bounds.M8PublicRegistryBounds)
	require.NoError(t, err)
	for _, c := range []struct {
		from, to uint64
		included bool
	}{{1, 2, false}, {1, 3, false}, {2, 1, true}} {
		actual := registry.CompatibilityReadback(ref(c.from), ref(c.to))
		require.True(t, actual.Declared)
		require.Equal(t, c.included, actual.StructuralInclusion)
	}
}
