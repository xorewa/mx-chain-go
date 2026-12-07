package drwa

import (
	"crypto/sha256"
	"testing"

	"github.com/multiversx/mx-chain-go/common/esdtmetadata"
	"github.com/multiversx/mx-chain-go/common/txpublic"
	"github.com/multiversx/mx-chain-go/config"
	"github.com/stretchr/testify/require"
)

// Detached ordinary display catalogue only. The fixture selects no actual
// release, mutation permission, public origin, authority or runtime rule.
func ordinaryReadbackCatalogue(t *testing.T) (*M8PublicRegistry, M8PublicReference, M8PublicReference, M8PublicMemberBytes) {
	t.Helper()
	from, to := M8PublicReference{ID: "DISPLAY", Version: 1}, M8PublicReference{ID: "DISPLAY", Version: 2}
	commit, reference := M8PublicReference{ID: "DISPLAY-COMMIT", Version: 1}, M8PublicReference{ID: "DISPLAY-REFERENCE", Version: 1}
	field := func(id string, typ M8PublicTypeDescriptor) M8PublicFieldDescriptor {
		return M8PublicFieldDescriptor{ID: id, Type: typ, MaximumCount: 1, MaximumValueBytes: 32, MaximumFieldBytes: 32, MutationClass: 1, FreezeAnchor: 3}
	}
	schema := func(ref M8PublicReference, labels []string) M8PublicSchemaDescriptor {
		return M8PublicSchemaDescriptor{Identity: ref, ConstructionID: "REPORT", ConstructionKind: 4, MaximumEncodedBytes: 256, Fields: []M8PublicFieldDescriptor{
			field("category", M8PublicTypeDescriptor{Kind: 1, CodecID: "ENUM", EnumIDs: labels}),
			field("commitment", M8PublicTypeDescriptor{Kind: 6, CodecID: "HASH", Reference: &commit}),
			field("quantity", M8PublicTypeDescriptor{Kind: 2, CodecID: "UINT", MinimumMagnitude: []byte{0}, MaximumMagnitude: []byte{255}}),
			field("reference", M8PublicTypeDescriptor{Kind: 7, CodecID: "URI", Reference: &reference}),
		}}
	}
	d := M8PublicMemberDeclaration{Data: M8StaticPublicData{
		Registry: M8PublicReference{ID: "DISPLAY-REGISTRY", Version: 1}, Catalogue: M8PublicReference{ID: "DISPLAY-CATALOGUE", Version: 1},
		Schemas:                  []M8PublicSchemaDescriptor{schema(from, []string{"A"}), schema(to, []string{"A", "B"})},
		Constructions:            []M8PublicConstructionDescriptor{{ID: "REPORT", Kind: 4, NativeContractID: "REPORT-FIXTURE", ProducerSymbols: []string{"fixture.producer"}, ConsumerSymbols: []string{"fixture.consumer"}}},
		CommitmentProfiles:       []M8PublicProfileDescriptor{{Identity: commit, ConstructionID: "REPORT", RuleID: "COMMITMENT-DECLARATION", CodecID: "HASH", MaximumEncodedBytes: 32}},
		ReferenceProfiles:        []M8PublicProfileDescriptor{{Identity: reference, ConstructionID: "REPORT", RuleID: "REFERENCE-DECLARATION", CodecID: "URI", MaximumEncodedBytes: 32}},
		UninterpretedRuleRecords: 2,
	}, PublicRules: []M8PublicCatalogueRuleDeclaration{
		{ID: "COMMITMENT-DECLARATION", Kind: 8, NativeContractID: "FIXTURE-IDENTITY", OwnerSymbols: []string{"fixture.description"}},
		{ID: "REFERENCE-DECLARATION", Kind: 9, NativeContractID: "FIXTURE-REFERENCE", OwnerSymbols: []string{"fixture.description"}},
	}}
	for _, id := range []string{"ENUM", "HASH", "UINT", "URI"} {
		d.Data.Codecs = append(d.Data.Codecs, M8PublicCodecDescriptor{ID: id, NativeContractID: "FIXTURE-CODEC", OwnerSymbols: []string{"fixture.codec"}})
	}
	b := M8PublicCatalogueConstructionBounds{M8PublicRegistryBounds: M8PublicRegistryBounds{M8StaticPublicBounds: M8StaticPublicBounds{
		RegistryBytes: 8192, CatalogueBytes: 8192, Schemas: 2, FieldsPerSchema: 4, EnumMembers: 2, CommitmentProfiles: 1, ReferenceProfiles: 1, CompatibilityEdges: 1, Constructions: 1, Codecs: 4, CatalogueRules: 2, SymbolsPerEntry: 1, IDBytes: 64, DescriptorBytes: 512, SymbolBytes: 64}, DescriptorDepth: 1, DescriptorGraphNodes: 2}, ParametersPerRule: 1, ParameterValueBytes: 16}
	members, err := BuildM8PublicMembers(d, b)
	require.NoError(t, err)
	owner, err := ConstructM8PublicRegistry(members.Registry, members.Catalogue, b.M8PublicRegistryBounds)
	require.NoError(t, err)
	return owner, from, to, members
}

func TestOrdinaryM8PublicMetadataReadback(t *testing.T) {
	owner, from, to, members := ordinaryReadbackCatalogue(t)
	empty, ok := owner.OrdinaryMetadataReadback(M8PublicReference{ID: "DISPLAY", Version: 3}, M8OrdinaryMetadataSelection{})
	require.False(t, ok)
	require.Equal(t, M8OrdinaryMetadataReadback{}, empty)
	base, ok := owner.OrdinaryMetadataReadback(from, M8OrdinaryMetadataSelection{})
	require.True(t, ok)
	require.Equal(t, sha256.Sum256(members.Registry), base.RegistryDigest)
	require.Equal(t, sha256.Sum256(members.Catalogue), base.CatalogueDigest)
	require.Len(t, base.NativeProducers, 8)
	require.EqualValues(t, 10000, base.NativeRoyaltyDomain.Maximum)
	for _, field := range base.Fields {
		require.Equal(t, "unselected", field.Disposition)
		require.Nil(t, field.Descriptor)
	}
	require.Nil(t, base.PublicName)
	require.Nil(t, base.PublicReferences)
	require.Nil(t, base.CreatorMeasurement)
	one := esdtmetadata.PublicationReferenceID{ID: "DOC", Version: 1}
	sel := M8OrdinaryMetadataSelection{Name: "category", Royalties: "quantity", Hash: "commitment", URIs: "reference", Attributes: "not-in-schema",
		NativeWireBounds: &esdtmetadata.NativeMetadataWireBounds{NameBytes: 3, CreatorBytes: 4},
		PublicDisclosure: &M8OrdinaryPublicDisclosureInput{Revision: 9, PublishedDocument: []byte("detached example")},
		PublicName: &M8OrdinaryPublicNameInput{Labels: []esdtmetadata.NativeLabelEntry{{ID: "A", Value: []byte("Art")}}, SelectedID: "A",
			CompareTo: &M8OrdinaryPublicNameComparisonInput{Schema: to, FieldID: "category", Labels: []esdtmetadata.NativeLabelEntry{{ID: "A", Value: []byte("Art")}, {ID: "B", Value: []byte("Books")}}}},
		PublicReferences:   &M8OrdinaryPublicReferenceInput{Entries: []esdtmetadata.PublicationReferenceEntry{{Reference: one, NativeURI: []byte("https://example.invalid/doc")}}, Selected: []esdtmetadata.PublicationReferenceID{one}},
		CreatorMeasurement: &M8OrdinaryCreatorInput{Converter: config.PubkeyConfig{Type: "hex", Length: 4}, NativeCreator: []byte{1, 2, 3, 4}},
	}
	got, ok := owner.OrdinaryMetadataReadback(from, sel)
	require.True(t, ok)
	require.Equal(t, from, got.Schema)
	require.True(t, got.NativeWireMeasurement.Representable)
	require.EqualValues(t, 11, got.NativeWireMeasurement.Size.Total)
	require.EqualValues(t, 9, got.PublicDisclosure.Revision)
	require.Equal(t, sha256.Sum256(sel.PublicDisclosure.PublishedDocument), got.PublicDisclosure.PublishedByteIdentity)
	require.EqualValues(t, len(sel.PublicDisclosure.PublishedDocument), got.PublicDisclosure.PublishedByteCount)
	require.Equal(t, []byte{10, 8, 0, 0, 0, 0, 0, 0, 0, 9}, got.PublicDisclosure.NativeAttributes)
	require.True(t, got.PublicName.Compiled)
	require.True(t, got.PublicName.SelectionFound)
	require.True(t, got.PublicName.DeclaredEnumIDsMatch)
	require.Equal(t, []byte("Art"), got.PublicName.NativeValue)
	require.EqualValues(t, 3, got.PublicName.MaximumValueBytes)
	require.EqualValues(t, 5, got.PublicName.MaximumFieldBytes)
	require.True(t, got.PublicName.Comparison.Compared)
	require.True(t, got.PublicName.Comparison.NativeValueInclusion)
	require.True(t, got.PublicReferences.Compiled)
	require.True(t, got.PublicReferences.SelectionFound)
	require.Equal(t, [][]byte{[]byte("https://example.invalid/doc")}, got.PublicReferences.Native.URIs)
	require.Equal(t, &M8PublicReference{ID: "DISPLAY-REFERENCE", Version: 1}, got.PublicReferences.DeclaredReferenceProfile)
	require.True(t, got.CreatorMeasurement.ConverterAvailable)
	require.EqualValues(t, 8, got.CreatorMeasurement.Native.DisplayBytes)
	require.True(t, got.CreatorMeasurement.Native.RoundTrip)
	byID := map[string]M8OrdinaryMetadataFieldReadback{}
	for _, field := range got.Fields {
		byID[field.SelectedFieldID] = field
	}
	require.Equal(t, "selected_field_not_present", byID["not-in-schema"].Disposition)
	require.Nil(t, byID["not-in-schema"].Descriptor)
	require.Equal(t, "candidate_descriptor_only", byID["quantity"].Disposition)
	require.Equal(t, "UINT", byID["quantity"].DeclaredCodec.ID)
	require.Equal(t, uint8(8), byID["commitment"].DeclaredRuleKind)
	require.Equal(t, uint8(9), byID["reference"].DeclaredRuleKind)
	// A returned declaration is detached, not a mutable registry owner.
	byID["quantity"].DeclaredCodec.OwnerSymbols[0] = "caller-only"
	again, ok := owner.OrdinaryMetadataReadback(from, sel)
	require.True(t, ok)
	for _, field := range again.Fields {
		if field.SelectedFieldID == "quantity" {
			require.Equal(t, []string{"fixture.codec"}, field.DeclaredCodec.OwnerSymbols)
		}
	}
}

func TestOrdinaryM8PublicMetadataUnselectedMaterial(t *testing.T) {
	owner, from, to, _ := ordinaryReadbackCatalogue(t)
	labels := []esdtmetadata.NativeLabelEntry{{ID: "A", Value: []byte("Art")}}
	for _, tc := range []struct {
		name                          string
		source, target                []esdtmetadata.NativeLabelEntry
		targetSchema                  M8PublicReference
		compiled, compared, inclusion bool
	}{
		{"source not supplied", nil, labels, to, false, false, false},
		{"target not supplied", labels, nil, to, true, false, false},
		{"target version not supplied", labels, labels, M8PublicReference{ID: "DISPLAY", Version: 3}, true, false, false},
		{"native label changed", labels, []esdtmetadata.NativeLabelEntry{{ID: "A", Value: []byte("Art catalogue")}, {ID: "B", Value: []byte("Books")}}, to, true, true, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got, ok := owner.OrdinaryMetadataReadback(from, M8OrdinaryMetadataSelection{Name: "category", PublicName: &M8OrdinaryPublicNameInput{Labels: tc.source, SelectedID: "missing", CompareTo: &M8OrdinaryPublicNameComparisonInput{Schema: tc.targetSchema, FieldID: "category", Labels: tc.target}}, PublicReferences: &M8OrdinaryPublicReferenceInput{}, CreatorMeasurement: &M8OrdinaryCreatorInput{Converter: config.PubkeyConfig{Type: "unselected"}}})
			require.True(t, ok)
			require.Equal(t, tc.compiled, got.PublicName.Compiled)
			require.False(t, got.PublicName.SelectionFound)
			require.Equal(t, tc.compared, got.PublicName.Comparison.Compared)
			require.Equal(t, tc.inclusion, got.PublicName.Comparison.NativeValueInclusion)
			require.False(t, got.PublicReferences.Compiled)
			require.False(t, got.PublicReferences.SelectionFound)
			require.Nil(t, got.PublicReferences.DeclaredReferenceProfile)
			require.False(t, got.CreatorMeasurement.ConverterAvailable)
		})
	}
}

func TestOrdinaryM8PublicOutputReadback(t *testing.T) {
	owner, from, _, members := ordinaryReadbackCatalogue(t)
	for _, source := range txpublic.Representations() {
		t.Run(string(source.Kind), func(t *testing.T) {
			chosen := source.Fields[0].Name
			got, ok := owner.OrdinaryOutputReadback(from, M8OrdinaryOutputSelection{Source: source.Kind, Fields: map[string]string{chosen: "quantity"}})
			require.True(t, ok)
			require.Equal(t, source.Kind, got.Source)
			require.Equal(t, from, got.Schema)
			require.Equal(t, sha256.Sum256(members.Registry), got.RegistryDigest)
			require.Equal(t, source.NativeDTO, got.NativeDTO)
			require.Equal(t, source.DisplayDTO, got.DisplayDTO)
			require.Equal(t, source.DisplayOwner, got.DisplayOwner)
			require.Len(t, got.Fields, len(source.Fields))
			for i, field := range got.Fields {
				require.Equal(t, source.Fields[i], field.Native)
				if i == 0 {
					require.Equal(t, "candidate_descriptor_only", field.Disposition)
					require.Equal(t, "quantity", field.Descriptor.ID)
				} else {
					require.Equal(t, "unselected", field.Disposition)
				}
			}
			switch source.Kind {
			case txpublic.Log:
				require.Equal(t, txpublic.LogPersistenceOwner, got.NativeLogPersistenceOwner)
				require.Empty(t, got.MetadataEventSources)
			case txpublic.Event:
				require.Equal(t, txpublic.LogPersistenceOwner, got.NativeLogPersistenceOwner)
				require.NotEmpty(t, got.MetadataEventSources)
			case txpublic.Receipt:
				require.Empty(t, got.NativeLogPersistenceOwner)
				require.NotEmpty(t, got.OrdinaryShardReceiptSources)
			}
			missing, ok := owner.OrdinaryOutputReadback(from, M8OrdinaryOutputSelection{Source: source.Kind, Fields: map[string]string{"unlisted-native-field": "quantity"}})
			require.False(t, ok)
			require.Equal(t, M8OrdinaryOutputReadback{}, missing)
		})
	}
	for _, tc := range []struct {
		ref  M8PublicReference
		kind txpublic.Kind
	}{{from, "unselected"}, {M8PublicReference{ID: "DISPLAY", Version: 3}, txpublic.Log}} {
		got, ok := owner.OrdinaryOutputReadback(tc.ref, M8OrdinaryOutputSelection{Source: tc.kind})
		require.False(t, ok)
		require.Equal(t, M8OrdinaryOutputReadback{}, got)
	}
}
