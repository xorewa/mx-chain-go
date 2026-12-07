package drwa

import (
	"testing"

	"github.com/stretchr/testify/require"
)

// A publication consumer can have a smaller independent label or symbol
// budget than the editor. All inputs here are valid detached public documents;
// an incomplete display is not returned as the complete catalogue.
func TestOrdinaryM8PublicCatalogueSectionBudgets(t *testing.T) {
	for _, tc := range []struct {
		name  string
		edit  func(*M8StaticPublicData)
		limit func(*M8StaticPublicBounds)
	}{
		{"catalogue heading", func(d *M8StaticPublicData) { d.Catalogue.ID = "EDITORIAL-CATALOGUE" }, func(b *M8StaticPublicBounds) { b.IDBytes = 8 }},
		{"construction count", func(d *M8StaticPublicData) {
			d.Constructions = append(d.Constructions, M8PublicConstructionDescriptor{
				ID: "Z", Kind: 4, NativeContractID: "Z", ProducerSymbols: []string{"a"}, ConsumerSymbols: []string{"b"},
			})
		}, func(b *M8StaticPublicBounds) { b.Constructions = 1 }},
		{"construction label", func(d *M8StaticPublicData) {
			d.Constructions = append(d.Constructions, M8PublicConstructionDescriptor{
				ID: "Z-EDITORIAL-LABEL", Kind: 4, NativeContractID: "Z", ProducerSymbols: []string{"a"}, ConsumerSymbols: []string{"b"},
			})
		}, func(b *M8StaticPublicBounds) { b.IDBytes = 8 }},
		{"construction description", func(d *M8StaticPublicData) { d.Constructions[0].NativeContractID = "EDITORIAL-DESCRIPTION" }, func(b *M8StaticPublicBounds) { b.IDBytes = 8 }},
		{"consumer label", func(d *M8StaticPublicData) { d.Constructions[0].ConsumerSymbols = []string{"fixture.read.publication"} }, func(b *M8StaticPublicBounds) { b.SymbolBytes = 8 }},
		{"unused codec label", func(d *M8StaticPublicData) {
			d.Codecs = append(d.Codecs, M8PublicCodecDescriptor{
				ID: "Z-OPTIONAL-EDITORIAL-LABEL", NativeContractID: "Z", OwnerSymbols: []string{"a"},
			})
		}, func(b *M8StaticPublicBounds) { b.IDBytes = 8 }},
		{"codec description", func(d *M8StaticPublicData) { d.Codecs[0].NativeContractID = "EDITORIAL-DESCRIPTION" }, func(b *M8StaticPublicBounds) { b.IDBytes = 8 }},
		{"codec owner label", func(d *M8StaticPublicData) { d.Codecs[0].OwnerSymbols = []string{"fixture.read.publication"} }, func(b *M8StaticPublicBounds) { b.SymbolBytes = 8 }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			d := ordinaryM8PublicStaticReportFixture(t)
			tc.edit(&d)
			b := M8PublicCatalogueConstructionBounds{M8PublicRegistryBounds: M8PublicRegistryBounds{M8StaticPublicBounds: M8StaticPublicBounds{
				RegistryBytes: 4096, CatalogueBytes: 4096, Schemas: 1, FieldsPerSchema: 1, EnumMembers: 1,
				CommitmentProfiles: 1, ReferenceProfiles: 1, CompatibilityEdges: 1, Constructions: 2, Codecs: 2, CatalogueRules: 1,
				SymbolsPerEntry: 1, IDBytes: 64, DescriptorBytes: 256, SymbolBytes: 64,
			}, DescriptorDepth: 1, DescriptorGraphNodes: 1}, ParametersPerRule: 1, ParameterValueBytes: 8}
			material, err := BuildM8PublicMembers(M8PublicMemberDeclaration{Data: d}, b)
			require.NoError(t, err)
			full, err := ReadM8StaticPublicData(material.Registry, material.Catalogue, b.M8StaticPublicBounds)
			require.NoError(t, err)
			require.Equal(t, d, full)
			compact := b.M8StaticPublicBounds
			tc.limit(&compact)
			partial, err := ReadM8StaticPublicData(material.Registry, material.Catalogue, compact)
			require.Error(t, err)
			require.Empty(t, partial)
		})
	}
}

func ordinaryM8PublicStaticReportFixture(t *testing.T) M8StaticPublicData {
	t.Helper()
	return M8StaticPublicData{
		Registry: M8PublicReference{ID: "REG", Version: 1}, Catalogue: M8PublicReference{ID: "CAT", Version: 1},
		Schemas: []M8PublicSchemaDescriptor{{Identity: M8PublicReference{ID: "RPT", Version: 1}, ConstructionID: "C",
			ConstructionKind: 4, MaximumEncodedBytes: 64, Fields: []M8PublicFieldDescriptor{{ID: "ready", Type: M8PublicTypeDescriptor{Kind: 3, CodecID: "D"},
				MaximumCount: 1, MaximumValueBytes: 8, MaximumFieldBytes: 8, MutationClass: 1, FreezeAnchor: 3}}}},
		Constructions: []M8PublicConstructionDescriptor{{ID: "C", Kind: 4, NativeContractID: "format", ProducerSymbols: []string{"author"}, ConsumerSymbols: []string{"reader"}}},
		Codecs:        []M8PublicCodecDescriptor{{ID: "D", NativeContractID: "format", OwnerSymbols: []string{"reader"}}},
	}
}

// A declared comparison of two ordinary reports is not proof of equivalent
// display shape. A different public content descriptor remains distinguishable.
func TestOrdinaryM8PublicCatalogueContentDescriptorComparison(t *testing.T) {
	d := ordinaryM8PublicStaticReportFixture(t)
	from := d.Schemas[0].Identity
	to := M8PublicReference{ID: from.ID, Version: 2}
	other := M8PublicReference{ID: from.ID, Version: 3}
	one := M8PublicReference{ID: "REF", Version: 1}
	two := M8PublicReference{ID: "REF", Version: 2}
	field := d.Schemas[0].Fields[0]
	field.ID = "document"
	field.Type = M8PublicTypeDescriptor{Kind: 7, CodecID: "D", Reference: &one}
	d.Schemas[0].Fields = []M8PublicFieldDescriptor{field}
	next := d.Schemas[0]
	next.Identity = to
	changed := next
	changed.Identity = other
	field.Type.Reference = &two
	changed.Fields = []M8PublicFieldDescriptor{field}
	d.Schemas = append(d.Schemas, next, changed)
	d.ReferenceProfiles = []M8PublicProfileDescriptor{
		{Identity: one, ConstructionID: "C", RuleID: "EDITORIAL", CodecID: "D", MaximumEncodedBytes: 8},
		{Identity: two, ConstructionID: "C", RuleID: "EDITORIAL", CodecID: "D", MaximumEncodedBytes: 8},
	}
	d.CompatibilityEdges = []M8PublicCompatibilityDescriptor{{From: from, To: to}, {From: from, To: other}}
	d.UninterpretedRuleRecords = 1
	decl := M8PublicMemberDeclaration{Data: d, PublicRules: []M8PublicCatalogueRuleDeclaration{
		{ID: "EDITORIAL", Kind: 9, NativeContractID: "opaque-fixture-description", OwnerSymbols: []string{"fixture.editor"}},
	}}
	b := M8PublicCatalogueConstructionBounds{M8PublicRegistryBounds: M8PublicRegistryBounds{M8StaticPublicBounds: M8StaticPublicBounds{
		RegistryBytes: 4096, CatalogueBytes: 4096, Schemas: 3, FieldsPerSchema: 1, EnumMembers: 1,
		CommitmentProfiles: 1, ReferenceProfiles: 2, CompatibilityEdges: 2, Constructions: 1, Codecs: 1,
		CatalogueRules: 1, SymbolsPerEntry: 1, IDBytes: 64, DescriptorBytes: 256, SymbolBytes: 64,
	}, DescriptorDepth: 1, DescriptorGraphNodes: 3}, ParametersPerRule: 1, ParameterValueBytes: 8}
	material, err := BuildM8PublicMembers(decl, b)
	require.NoError(t, err)
	reg, err := ConstructM8PublicRegistry(material.Registry, material.Catalogue, b.M8PublicRegistryBounds)
	require.NoError(t, err)
	actual := reg.CompatibilityReadback(from, to)
	require.True(t, actual.Declared)
	require.True(t, actual.StructuralInclusion)
	actual = reg.CompatibilityReadback(from, other)
	require.True(t, actual.Declared)
	require.False(t, actual.StructuralInclusion)
}

// An unused slot in a detached editorial report has an explicit empty
// descriptor. This tests representation only, not permission to omit any
// actual approved publication field.
func TestOrdinaryM8PublicCatalogueUnusedReportSlot(t *testing.T) {
	d := ordinaryM8PublicStaticReportFixture(t)
	slot := M8PublicFieldDescriptor{ID: "unused", Prohibited: true}
	d.Schemas[0].Fields = append(d.Schemas[0].Fields, slot)
	next := d.Schemas[0]
	next.Identity.Version = 2
	d.Schemas = append(d.Schemas, next)
	d.CompatibilityEdges = []M8PublicCompatibilityDescriptor{{From: d.Schemas[0].Identity, To: next.Identity}}
	b := M8PublicCatalogueConstructionBounds{M8PublicRegistryBounds: M8PublicRegistryBounds{M8StaticPublicBounds: M8StaticPublicBounds{
		RegistryBytes: 4096, CatalogueBytes: 4096, Schemas: 2, FieldsPerSchema: 2, EnumMembers: 1,
		CommitmentProfiles: 1, ReferenceProfiles: 1, CompatibilityEdges: 1, Constructions: 1, Codecs: 1,
		CatalogueRules: 1, SymbolsPerEntry: 1, IDBytes: 64, DescriptorBytes: 256, SymbolBytes: 64,
	}, DescriptorDepth: 1, DescriptorGraphNodes: 2}, ParametersPerRule: 1, ParameterValueBytes: 8}
	members, err := BuildM8PublicMembers(M8PublicMemberDeclaration{Data: d}, b)
	require.NoError(t, err)
	registry, err := ConstructM8PublicRegistry(members.Registry, members.Catalogue, b.M8PublicRegistryBounds)
	require.NoError(t, err)
	for _, schema := range d.Schemas {
		got, found := registry.SchemaReadback(schema.Identity)
		require.True(t, found)
		require.Equal(t, schema, got.Schema)
		require.Equal(t, slot, got.Schema.Fields[1])
	}
	comparison := registry.CompatibilityReadback(d.Schemas[0].Identity, next.Identity)
	require.True(t, comparison.Declared)
	require.True(t, comparison.StructuralInclusion)
}
