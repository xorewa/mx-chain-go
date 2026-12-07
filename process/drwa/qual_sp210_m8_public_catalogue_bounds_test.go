package drwa

import (
	"crypto/sha256"
	"encoding/binary"
	"testing"

	"github.com/multiversx/mx-chain-core-go/data/batch"
	"github.com/multiversx/mx-chain-core-go/marshal"
	"github.com/stretchr/testify/require"
)

// The existing P1 public-only fixture shapes are used at their independently
// measured exact representation bounds. These limits and identifiers are
// detached test inputs, never selected release values or mutation permissions.
func TestQualM8OrdinaryPublicCatalogueExactBounds(t *testing.T) {
	frame := func(parts ...[]byte) []byte {
		t.Helper()
		raw, err := batch.New(parts...).Marshal()
		require.NoError(t, err)
		return raw
	}
	u32 := func(n uint32) []byte { return binary.BigEndian.AppendUint32(nil, n) }
	u64 := func(n uint64) []byte { return binary.BigEndian.AppendUint64(nil, n) }
	ref := func(r M8PublicReference) []byte { return frame([]byte(r.ID), u64(r.Version)) }
	const constructionID = "FIXTURE-CONSTRUCTION"
	identity := M8PublicReference{ID: "FIXTURE-METADATA", Version: 1}
	commitRef := M8PublicReference{ID: "FIXTURE-COMMIT-PROFILE", Version: 3}
	uriRef := M8PublicReference{ID: "FIXTURE-REF-PROFILE", Version: 4}
	commit := M8PublicProfileDescriptor{Identity: commitRef, ConstructionID: constructionID,
		RuleID: "FIXTURE-COMMIT-RULE", CodecID: "FIXTURE-COMMIT", MaximumEncodedBytes: 16}
	uri := M8PublicProfileDescriptor{Identity: uriRef, ConstructionID: constructionID,
		RuleID: "FIXTURE-REF-RULE", CodecID: "FIXTURE-REF", MaximumEncodedBytes: 16}
	fields := []M8PublicFieldDescriptor{
		{ID: "fixture_commitment", Type: M8PublicTypeDescriptor{Kind: 6, CodecID: commit.CodecID, Reference: &commitRef}, MaximumCount: 2, MaximumValueBytes: 16, MaximumFieldBytes: 32, MutationClass: 1, FreezeAnchor: 1},
		{ID: "fixture_enum", Type: M8PublicTypeDescriptor{Kind: 1, CodecID: "FIXTURE-ENUM", EnumIDs: []string{"A", "B"}}, MaximumCount: 2, MaximumValueBytes: 16, MaximumFieldBytes: 32, Indexed: true, MutationClass: 1, FreezeAnchor: 1},
		{ID: "fixture_reference", Type: M8PublicTypeDescriptor{Kind: 7, CodecID: uri.CodecID, Reference: &uriRef}, MaximumCount: 2, MaximumValueBytes: 16, MaximumFieldBytes: 32, MutationClass: 1, FreezeAnchor: 1},
	}
	data := M8StaticPublicData{
		Registry: M8PublicReference{ID: "FIXTURE-REGISTRY", Version: 1}, Catalogue: M8PublicReference{ID: "FIXTURE-CATALOGUE", Version: 1},
		Schemas:            []M8PublicSchemaDescriptor{{Identity: identity, ConstructionID: constructionID, ConstructionKind: 1, MaximumEncodedBytes: 256, Fields: fields}},
		CommitmentProfiles: []M8PublicProfileDescriptor{commit}, ReferenceProfiles: []M8PublicProfileDescriptor{uri},
		Constructions: []M8PublicConstructionDescriptor{{ID: constructionID, Kind: 1, NativeContractID: "FIXTURE-CONTRACT", ProducerSymbols: []string{"fixture.producer"}, ConsumerSymbols: []string{"fixture.consumer"}}},
		Codecs: []M8PublicCodecDescriptor{
			{ID: commit.CodecID, NativeContractID: "FIXTURE-CODEC", OwnerSymbols: []string{"fixture.codec"}},
			{ID: "FIXTURE-ENUM", NativeContractID: "FIXTURE-CODEC", OwnerSymbols: []string{"fixture.codec"}},
			{ID: uri.CodecID, NativeContractID: "FIXTURE-CODEC", OwnerSymbols: []string{"fixture.codec"}},
		}, UninterpretedRuleRecords: 2,
	}
	params := []M8PublicParameterDeclaration{
		{ID: "a", Kind: 1, Value: []byte("A")}, {ID: "b", Kind: 2, Value: []byte{0}},
		{ID: "c", Kind: 3, Value: []byte{0}}, {ID: "d", Kind: 4, IDs: []string{"A", "B"}},
		{ID: "e", Kind: 5, Value: []byte("DETACHED")},
	}
	declaration := M8PublicMemberDeclaration{Data: data, PublicRules: []M8PublicCatalogueRuleDeclaration{
		{ID: commit.RuleID, Kind: 8, NativeContractID: "FIXTURE-RULE", OwnerSymbols: []string{"fixture.rule"}, Parameters: params},
		{ID: uri.RuleID, Kind: 9, NativeContractID: "FIXTURE-RULE", OwnerSymbols: []string{"fixture.rule"}},
	}}

	// Construct the exact expected bytes independently from BuildM8PublicMembers.
	// The three field tuples have independently encoded types and explicit flags.
	fieldWire := func(id string, kind byte, typeTuple []byte, indexed byte) []byte {
		return frame([]byte(id), []byte{kind}, typeTuple, u32(0), u32(2), u64(16), u64(32), []byte{indexed}, []byte{1}, []byte{1}, []byte{0})
	}
	f1 := fieldWire("fixture_commitment", 6, frame([]byte("FIXTURE-COMMIT"), ref(commitRef)), 0)
	f2 := fieldWire("fixture_enum", 1, frame([]byte("FIXTURE-ENUM"), frame([]byte("A"), []byte("B"))), 1)
	f3 := fieldWire("fixture_reference", 7, frame([]byte("FIXTURE-REF"), ref(uriRef)), 0)
	schema := frame([]byte("DRWA/PUBLIC_DATA_SCHEMA/v1"), []byte(identity.ID), u64(1), []byte(constructionID), []byte{1}, u64(256), frame(f1, f2, f3))
	profile := func(tag string, p M8PublicProfileDescriptor) []byte {
		return frame([]byte(tag), []byte(p.Identity.ID), u64(p.Identity.Version), []byte(constructionID), []byte(p.RuleID), []byte(p.CodecID), u64(16))
	}
	registry := frame([]byte("DRWA/PUBLIC_DATA_SCHEMA_REGISTRY/v1"), []byte("FIXTURE-REGISTRY"), u64(1), frame(schema),
		frame(profile("DRWA/PUBLIC_COMMITMENT_PROFILE/v1", commit)), frame(profile("DRWA/PUBLIC_REFERENCE_PROFILE/v1", uri)), nil)
	construction := frame([]byte(constructionID), []byte{1}, []byte("FIXTURE-CONTRACT"), frame([]byte("fixture.producer")), frame([]byte("fixture.consumer")))
	codec := func(id string) []byte {
		return frame([]byte(id), []byte("FIXTURE-CODEC"), frame([]byte("fixture.codec")))
	}
	setValue := frame([]byte("A"), []byte("B"))
	paramRows := frame(frame([]byte("a"), []byte{1}, []byte("A")), frame([]byte("b"), []byte{2}, []byte{0}),
		frame([]byte("c"), []byte{3}, []byte{0}), frame([]byte("d"), []byte{4}, setValue), frame([]byte("e"), []byte{5}, []byte("DETACHED")))
	commitRule := frame([]byte(commit.RuleID), []byte{8}, []byte("FIXTURE-RULE"), frame([]byte("fixture.rule")), paramRows)
	uriRule := frame([]byte(uri.RuleID), []byte{9}, []byte("FIXTURE-RULE"), frame([]byte("fixture.rule")), nil)
	catalogue := frame([]byte("DRWA/M8_NORMATIVE_CATALOGUE/v1"), []byte("FIXTURE-CATALOGUE"), u64(1), frame(construction),
		frame(codec("FIXTURE-COMMIT"), codec("FIXTURE-ENUM"), codec("FIXTURE-REF")), frame(commitRule, uriRule))
	bounds := M8PublicCatalogueConstructionBounds{M8PublicRegistryBounds: M8PublicRegistryBounds{
		M8StaticPublicBounds: M8StaticPublicBounds{
			RegistryBytes: len(registry), CatalogueBytes: len(catalogue), Schemas: 1, FieldsPerSchema: 3, EnumMembers: 2,
			CommitmentProfiles: 1, ReferenceProfiles: 1, CompatibilityEdges: 1,
			Constructions: 1, Codecs: 3, CatalogueRules: 2, SymbolsPerEntry: 1,
			IDBytes: len(commitRef.ID), DescriptorBytes: max(len(f1), len(f2), len(f3)), SymbolBytes: len("fixture.producer"),
		}, DescriptorDepth: 1, DescriptorGraphNodes: 1,
	}, ParametersPerRule: len(params), ParameterValueBytes: max(len(setValue), len("DETACHED"))}

	members, err := BuildM8PublicMembers(declaration, bounds)
	require.NoError(t, err)
	require.Equal(t, registry, members.Registry)
	require.Equal(t, catalogue, members.Catalogue)
	readback, err := ReadM8PublicCatalogueDeclarations(registry, catalogue, bounds)
	require.NoError(t, err)
	require.Equal(t, declaration, readback)
	owner, err := ConstructM8PublicRegistry(members.Registry, members.Catalogue, bounds.M8PublicRegistryBounds)
	require.NoError(t, err)
	snapshot, ok := owner.SchemaReadback(identity)
	require.True(t, ok)
	require.Equal(t, declaration.Data.Schemas[0], snapshot.Schema)
	require.Equal(t, sha256.Sum256(registry), snapshot.RegistryDigest)
	require.Equal(t, sha256.Sum256(catalogue), snapshot.CatalogueDigest)

	// A detached catalogue can be complete at its publisher's selected
	// presentation budget and still be too large for a different report
	// consumer. Use the same valid public bytes throughout; no malformed
	// encoding, authority, or actual configuration is involved.
	for _, tc := range []struct {
		name  string
		limit func(*M8StaticPublicBounds)
	}{
		{"registry size not selected", func(b *M8StaticPublicBounds) { b.RegistryBytes = 0 }},
		{"registry report size", func(b *M8StaticPublicBounds) { b.RegistryBytes-- }},
		{"catalogue report size", func(b *M8StaticPublicBounds) { b.CatalogueBytes-- }},
		{"report has room for two fields", func(b *M8StaticPublicBounds) { b.FieldsPerSchema = 2 }},
		{"report has room for one category", func(b *M8StaticPublicBounds) { b.EnumMembers = 1 }},
		{"report has room for two codec declarations", func(b *M8StaticPublicBounds) { b.Codecs = 2 }},
		{"report has room for one catalogue declaration", func(b *M8StaticPublicBounds) { b.CatalogueRules = 1 }},
		{"report uses shorter labels", func(b *M8StaticPublicBounds) { b.IDBytes = 4 }},
		{"report uses shorter symbol names", func(b *M8StaticPublicBounds) { b.SymbolBytes = 4 }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			consumer := bounds.M8StaticPublicBounds
			tc.limit(&consumer)
			got, err := ReadM8StaticPublicData(registry, catalogue, consumer)
			require.Error(t, err)
			require.Equal(t, M8StaticPublicData{}, got)
			// The source is still a complete ordinary catalogue.
			got, err = ReadM8StaticPublicData(registry, catalogue, bounds.M8StaticPublicBounds)
			require.NoError(t, err)
			require.Equal(t, declaration.Data, got)
		})
	}
	// The independent parameter display budget may not have been selected
	// yet. The full static source remains unchanged and can be read later.
	for _, tc := range []struct {
		name  string
		limit func(*M8PublicCatalogueConstructionBounds)
	}{
		{"parameter display not selected", func(b *M8PublicCatalogueConstructionBounds) { b.ParametersPerRule = 0 }},
		{"single parameter display", func(b *M8PublicCatalogueConstructionBounds) { b.ParametersPerRule = 1 }},
		{"single byte parameter display", func(b *M8PublicCatalogueConstructionBounds) { b.ParameterValueBytes = 1 }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			consumer := bounds
			tc.limit(&consumer)
			got, err := ReadM8PublicCatalogueDeclarations(registry, catalogue, consumer)
			require.Error(t, err)
			require.Equal(t, M8PublicMemberDeclaration{}, got)
			got, err = ReadM8PublicCatalogueDeclarations(registry, catalogue, bounds)
			require.NoError(t, err)
			require.Equal(t, declaration, got)
		})
	}
	// A report may render an independently selected field, schema or
	// catalogue section. Exercise those owners with the same valid
	// source rows, including when the report's compact label budget is
	// shorter than the selected source description. No source bytes are
	// altered and no authority or operational policy is derived.
	t.Run("independent report sections", func(t *testing.T) {
		reader := func(labelBytes int) m8StaticReader {
			b := bounds.M8StaticPublicBounds
			b.IDBytes = labelBytes
			return m8StaticReader{codec: &registrationRecords{
				marshaller: &marshal.GogoProtoMarshalizer{}, maxBytes: max(b.RegistryBytes, b.CatalogueBytes),
			}, bounds: b}
		}
		complete := reader(bounds.IDBytes)
		gotField, err := complete.field(f2)
		require.NoError(t, err)
		require.Equal(t, fields[1], gotField)
		shortField := reader(len(fields[1].ID) - 1)
		gotField, err = shortField.field(f2)
		require.Error(t, err)
		require.Empty(t, gotField.ID)

		gotSchema, err := complete.schema(schema)
		require.NoError(t, err)
		require.Equal(t, data.Schemas[0], gotSchema)
		_, err = reader(len(identity.ID)).schema(schema)
		require.Error(t, err)

		uriBytes := profile("DRWA/PUBLIC_REFERENCE_PROFILE/v1", uri)
		gotProfile, err := complete.profile(uriBytes, "DRWA/PUBLIC_REFERENCE_PROFILE/v1")
		require.NoError(t, err)
		require.Equal(t, uri, gotProfile)
		_, err = reader(len(uri.Identity.ID)-1).profile(uriBytes, "DRWA/PUBLIC_REFERENCE_PROFILE/v1")
		require.Error(t, err)

		var gotCatalogue M8StaticPublicData
		require.NoError(t, complete.catalogue(catalogue, &gotCatalogue))
		require.Equal(t, data.Catalogue, gotCatalogue.Catalogue)
		require.Equal(t, data.Constructions, gotCatalogue.Constructions)
		require.Equal(t, data.Codecs, gotCatalogue.Codecs)
		require.Equal(t, data.UninterpretedRuleRecords, gotCatalogue.UninterpretedRuleRecords)
		var shortCatalogue M8StaticPublicData
		require.Error(t, reader(len(data.Catalogue.ID)).catalogue(catalogue, &shortCatalogue))
		require.Empty(t, shortCatalogue.Constructions)

		enumTuple := frame([]byte(fields[1].Type.CodecID), frame([]byte("A"), []byte("B")))
		gotType, err := complete.typeDescriptor([]byte{1}, enumTuple)
		require.NoError(t, err)
		require.Equal(t, fields[1].Type, gotType)
		gotType, err = reader(len(fields[1].Type.CodecID)-1).typeDescriptor([]byte{1}, enumTuple)
		require.Error(t, err)
		require.Empty(t, gotType.CodecID)

		// Independent publication sections can arrive separately. A missing
		// section is not an empty report, and a reference-profile report must
		// not display a commitment-profile document under the wrong heading.
		refMissing, err := complete.nestedReference(nil)
		require.Error(t, err)
		require.Empty(t, refMissing)
		schemaMissing, err := complete.schema(nil)
		require.Error(t, err)
		require.Empty(t, schemaMissing)
		schemaFromProfile, err := complete.schema(uriBytes)
		require.Error(t, err)
		require.Empty(t, schemaFromProfile)
		profileMissing, err := complete.profile(nil, "DRWA/PUBLIC_REFERENCE_PROFILE/v1")
		require.Error(t, err)
		require.Empty(t, profileMissing)
		commitBytes := profile("DRWA/PUBLIC_COMMITMENT_PROFILE/v1", commit)
		wrongSection, err := complete.profile(commitBytes, "DRWA/PUBLIC_REFERENCE_PROFILE/v1")
		require.Error(t, err)
		require.Empty(t, wrongSection)
		refAgain, err := complete.nestedReference(ref(uriRef))
		require.NoError(t, err)
		require.Equal(t, uriRef, refAgain)

		// An independently selected report budget may omit an entire
		// publication section while remaining valid for its other sections.
		for _, change := range []func(*M8StaticPublicBounds){
			func(b *M8StaticPublicBounds) { b.CommitmentProfiles = 0 },
			func(b *M8StaticPublicBounds) { b.ReferenceProfiles = 0 },
			func(b *M8StaticPublicBounds) { b.Schemas = 0 },
		} {
			limited := complete
			change(&limited.bounds)
			var partial M8StaticPublicData
			require.Error(t, limited.registry(registry, &partial))
		}
		var missingRegistry M8StaticPublicData
		require.Error(t, complete.registry(nil, &missingRegistry))
		require.Empty(t, missingRegistry)
		var missingCatalogue M8StaticPublicData
		require.Error(t, complete.catalogue(nil, &missingCatalogue))
		require.Empty(t, missingCatalogue)
		var roundTrip M8StaticPublicData
		require.NoError(t, complete.registry(registry, &roundTrip))
		require.NoError(t, complete.catalogue(catalogue, &roundTrip))
		require.Equal(t, data, roundTrip)

		var selectedWrongRegistry M8StaticPublicData
		require.Error(t, complete.registry(schema, &selectedWrongRegistry))
		require.Empty(t, selectedWrongRegistry)
		// The type selection can also be absent while the report author
		// is preparing its display. No substitute descriptor is returned.
		emptyType, err := complete.typeDescriptor(nil, nil)
		require.Error(t, err)
		require.Empty(t, emptyType)
		_, err = complete.typeDescriptor([]byte{1}, nil)
		require.Error(t, err)
		completeType, err := complete.typeDescriptor([]byte{1}, enumTuple)
		require.NoError(t, err)
		require.Equal(t, fields[1].Type, completeType)

		ids, err := m8PublicRuleIdentities(catalogue, bounds.M8StaticPublicBounds)
		require.NoError(t, err)
		require.Equal(t, map[string]uint8{commit.RuleID: 8, uri.RuleID: 9}, ids)
		ids, err = m8PublicRuleIdentities(nil, bounds.M8StaticPublicBounds)
		require.Error(t, err)
		require.Nil(t, ids)
		compactRules := bounds.M8StaticPublicBounds
		compactRules.CatalogueRules = 1
		ids, err = m8PublicRuleIdentities(catalogue, compactRules)
		require.Error(t, err)
		require.Nil(t, ids)
		compactRules = bounds.M8StaticPublicBounds
		compactRules.IDBytes = 4
		ids, err = m8PublicRuleIdentities(catalogue, compactRules)
		require.Error(t, err)
		require.Nil(t, ids)
	})

	// The publisher's own ordinary authoring budget may also be incomplete.
	// A failed draft must not emit a truncated replacement for the source.
	for _, tc := range []struct {
		name  string
		limit func(*M8PublicCatalogueConstructionBounds)
	}{
		{"publisher allocates only two fields", func(b *M8PublicCatalogueConstructionBounds) { b.FieldsPerSchema = 2 }},
		{"publisher descriptor room", func(b *M8PublicCatalogueConstructionBounds) { b.DescriptorBytes-- }},
		{"publisher type description not allocated", func(b *M8PublicCatalogueConstructionBounds) { b.DescriptorBytes = 1 }},
		{"publisher catalogue room", func(b *M8PublicCatalogueConstructionBounds) { b.CatalogueBytes-- }},
		{"publisher parameter room", func(b *M8PublicCatalogueConstructionBounds) { b.ParameterValueBytes = 1 }},
		{"publisher parameter count", func(b *M8PublicCatalogueConstructionBounds) { b.ParametersPerRule = 1 }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			draftBounds := bounds
			tc.limit(&draftBounds)
			got, err := BuildM8PublicMembers(declaration, draftBounds)
			require.Error(t, err)
			require.Equal(t, M8PublicMemberBytes{}, got)
			got, err = BuildM8PublicMembers(declaration, bounds)
			require.NoError(t, err)
			require.Equal(t, members, got)
		})
	}
	t.Run("source has not supplied a reference description", func(t *testing.T) {
		draft := declaration
		draft.Data.Schemas = append([]M8PublicSchemaDescriptor(nil), draft.Data.Schemas...)
		draft.Data.Schemas[0].Fields = append([]M8PublicFieldDescriptor(nil), draft.Data.Schemas[0].Fields...)
		draft.Data.Schemas[0].Fields[2].Type.Reference = nil
		got, err := BuildM8PublicMembers(draft, bounds)
		require.Error(t, err)
		require.Equal(t, M8PublicMemberBytes{}, got)
		got, err = BuildM8PublicMembers(declaration, bounds)
		require.NoError(t, err)
		require.Equal(t, members, got)
	})
}

func TestQualM8OrdinaryDescriptorEditorialText(t *testing.T) {
	// Presentation labels are not credentials or policy identifiers. A
	// blank entry or an ordinary multi-word label cannot be presented as
	// the selected compact descriptor identifier.
	got, err := m8DescriptorText([]byte("EXAMPLE"), 7)
	require.NoError(t, err)
	require.Equal(t, "EXAMPLE", got)
	for _, text := range []string{"", "A label", "EXAMPLE-LONG"} {
		got, err := m8DescriptorText([]byte(text), 8)
		require.Error(t, err)
		require.Empty(t, got)
	}
}
