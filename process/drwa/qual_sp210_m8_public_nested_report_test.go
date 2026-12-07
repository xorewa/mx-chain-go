package drwa

import (
	"testing"

	"github.com/stretchr/testify/require"
)

func TestQualM8OrdinaryNestedReport(t *testing.T) {
	leaf := M8PublicReference{ID: "DETAIL", Version: 1}
	parent := M8PublicReference{ID: "SUMMARY", Version: 1}
	field := func(id string, typ M8PublicTypeDescriptor) M8PublicFieldDescriptor {
		return M8PublicFieldDescriptor{ID: id, Type: typ, MaximumCount: 1,
			MaximumValueBytes: 16, MaximumFieldBytes: 16, MutationClass: 1, FreezeAnchor: 3}
	}
	d := M8PublicMemberDeclaration{Data: M8StaticPublicData{
		Registry:  M8PublicReference{ID: "REPORT-REGISTRY", Version: 1},
		Catalogue: M8PublicReference{ID: "REPORT-CATALOGUE", Version: 1},
		Schemas: []M8PublicSchemaDescriptor{
			{Identity: leaf, ConstructionID: "REPORT", ConstructionKind: 4, MaximumEncodedBytes: 64,
				Fields: []M8PublicFieldDescriptor{field("ready", M8PublicTypeDescriptor{Kind: 3, CodecID: "BOOL"})}},
			{Identity: parent, ConstructionID: "REPORT", ConstructionKind: 4, MaximumEncodedBytes: 64,
				Fields: []M8PublicFieldDescriptor{
					field("detail", M8PublicTypeDescriptor{Kind: 5, CodecID: "NESTED", Reference: &leaf}),
					field("second_detail", M8PublicTypeDescriptor{Kind: 5, CodecID: "NESTED", Reference: &leaf}),
				}},
		},
		Constructions: []M8PublicConstructionDescriptor{
			{ID: "REPORT", Kind: 4, NativeContractID: "REPORT-FIXTURE", ProducerSymbols: []string{"fixture.producer"}, ConsumerSymbols: []string{"fixture.consumer"}},
		},
		Codecs: []M8PublicCodecDescriptor{
			{ID: "BOOL", NativeContractID: "REPORT-BOOL", OwnerSymbols: []string{"fixture.bool"}},
			{ID: "NESTED", NativeContractID: "REPORT-NESTED", OwnerSymbols: []string{"fixture.nested"}},
		},
	}}
	bounds := M8PublicCatalogueConstructionBounds{
		M8PublicRegistryBounds: M8PublicRegistryBounds{
			M8StaticPublicBounds: M8StaticPublicBounds{RegistryBytes: 4096, CatalogueBytes: 4096,
				Schemas: 2, FieldsPerSchema: 2, EnumMembers: 2, CommitmentProfiles: 1, ReferenceProfiles: 1,
				CompatibilityEdges: 1, Constructions: 1, Codecs: 2, CatalogueRules: 1, SymbolsPerEntry: 1,
				IDBytes: 32, DescriptorBytes: 512, SymbolBytes: 32},
			DescriptorDepth: 2, DescriptorGraphNodes: 2,
		}, ParametersPerRule: 1, ParameterValueBytes: 16,
	}
	members, err := BuildM8PublicMembers(d, bounds)
	require.NoError(t, err)
	owner, err := ConstructM8PublicRegistry(members.Registry, members.Catalogue, bounds.M8PublicRegistryBounds)
	require.NoError(t, err)
	for _, want := range d.Data.Schemas {
		got, available := owner.SchemaReadback(want.Identity)
		require.True(t, available)
		require.Equal(t, want, got.Schema)
	}

	// The same complete published two-section report needs two levels
	// and two graph nodes. A one-level or one-section report budget
	// cannot replace the complete selected source.
	for _, name := range []string{"depth not selected", "one level", "one section"} {
		t.Run(name, func(t *testing.T) {
			compact := bounds
			switch name {
			case "depth not selected":
				compact.DescriptorDepth = 0
			case "one level":
				compact.DescriptorDepth = 1
			case "one section":
				compact.DescriptorGraphNodes = 1
			}
			got, err := ConstructM8PublicRegistry(members.Registry, members.Catalogue, compact.M8PublicRegistryBounds)
			require.Error(t, err)
			require.Nil(t, got)
			readback, err := ReadM8PublicCatalogueDeclarations(members.Registry, members.Catalogue, compact)
			require.Error(t, err)
			require.Empty(t, readback)
		})
	}
	missing, err := ConstructM8PublicRegistry(nil, members.Catalogue, bounds.M8PublicRegistryBounds)
	require.Error(t, err)
	require.Nil(t, missing)

	// Ordinary source attribution still pending. No replacement report
	// should be emitted until the publisher supplies its descriptions.
	for _, which := range []string{"producer", "codec", "schema", "field order"} {
		t.Run(which, func(t *testing.T) {
			draft := d
			draft.Data.Constructions = append([]M8PublicConstructionDescriptor(nil), d.Data.Constructions...)
			draft.Data.Codecs = append([]M8PublicCodecDescriptor(nil), d.Data.Codecs...)
			draft.Data.Schemas = append([]M8PublicSchemaDescriptor(nil), d.Data.Schemas...)
			switch which {
			case "producer":
				draft.Data.Constructions[0].ProducerSymbols = nil
			case "codec":
				draft.Data.Codecs[0].OwnerSymbols = nil
			case "schema":
				draft.Data.Schemas[0].MaximumEncodedBytes = 0
			case "field order":
				fields := d.Data.Schemas[1].Fields
				draft.Data.Schemas[1].Fields = []M8PublicFieldDescriptor{fields[1], fields[0]}
			}
			out, err := BuildM8PublicMembers(draft, bounds)
			require.Error(t, err)
			require.Empty(t, out)
		})
	}

	// The public descriptor authoring form may still be missing the
	// selected codec, dependent document, reference description or type.
	// Inspect shape only; no runtime operation or release policy is used.
	parentSchema := d.Data.Schemas[1]
	completeField := parentSchema.Fields[0]

	unselectedLimit := completeField
	unselectedLimit.MaximumValueBytes = 0 // editor has not supplied its value-size limit
	require.False(t, owner.fieldShape(parentSchema, unselectedLimit))
	require.True(t, owner.fieldShape(parentSchema, completeField))
	for _, pendingType := range []M8PublicTypeDescriptor{
		{Kind: 5, Reference: &leaf},  // source codec not supplied
		{Kind: 5, CodecID: "NESTED"}, // dependent schema not supplied
		{Kind: 7, CodecID: "NESTED"}, // public reference description not supplied
		{CodecID: "NESTED"},          // type not supplied
	} {
		pending := completeField
		pending.Type = pendingType
		require.False(t, owner.fieldShape(parentSchema, pending))
	}
	require.True(t, owner.fieldShape(parentSchema, completeField))
	readback, err := ReadM8PublicCatalogueDeclarations(members.Registry, members.Catalogue, bounds)
	require.NoError(t, err)
	require.Equal(t, d, readback)
}
