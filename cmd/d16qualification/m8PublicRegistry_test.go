//go:build drwa_d16_qualification

package main

import (
	"bytes"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"io"
	"testing"

	"github.com/multiversx/mx-chain-go/common/esdtmetadata"
	"github.com/multiversx/mx-chain-go/common/txpublic"
	"github.com/multiversx/mx-chain-go/config"
	"github.com/multiversx/mx-chain-go/process/drwa"
	"github.com/multiversx/mx-chain-go/vm/systemSmartContracts"
	"github.com/stretchr/testify/require"
)

// The expected fixture is encoded independently of the native Batch codec.
// Only public descriptor syntax is represented; no policy or release selected.
func TestQualM8OrdinaryPublicRegistryTool(t *testing.T) {
	frame := func(fields ...[]byte) []byte {
		var raw []byte
		for _, field := range fields {
			raw = append(raw, 10)
			raw = binary.AppendUvarint(raw, uint64(len(field)))
			raw = append(raw, field...)
		}
		return raw
	}
	u32 := func(v uint32) []byte { return binary.BigEndian.AppendUint32(nil, v) }
	u64 := func(v uint64) []byte { return binary.BigEndian.AppendUint64(nil, v) }
	ref := func(id string, v uint64) []byte { return frame([]byte(id), u64(v)) }
	field := func(id string, kind byte, typeData []byte, max uint64) []byte {
		return frame([]byte(id), []byte{kind}, typeData, u32(0), u32(1), u64(max), u64(max), []byte{0}, []byte{1}, []byte{3}, []byte{0})
	}
	schema := func(id string, v uint64, fields ...[]byte) []byte {
		return frame([]byte("DRWA/PUBLIC_DATA_SCHEMA/v1"), []byte(id), u64(v), []byte("FIXTURE-DESCRIPTOR"), []byte{4}, u64(256), frame(fields...))
	}
	profile := func(tag, id, codec, rule string) []byte {
		return frame([]byte(tag), []byte(id), u64(1), []byte("FIXTURE-DESCRIPTOR"), []byte(rule), []byte(codec), u64(16))
	}
	fields := func(version uint64) [][]byte {
		upper := byte(16)
		if version == 2 {
			upper = 32
		}
		enum := frame([]byte("A"))
		if version == 2 {
			enum = frame([]byte("A"), []byte("B"))
		}
		return [][]byte{
			field("a", 1, frame([]byte("ENUM"), enum), 32),
			field("b", 2, frame([]byte("UINT"), []byte{0}, []byte{upper}), 32),
			field("c", 3, frame([]byte("BOOL")), 16),
			field("d", 4, frame([]byte("FIXED"), []byte("FIXTURE-SHAPE"), u64(8)), 16),
			field("e", 5, frame([]byte("STRUCT"), ref("NESTED", version)), 32),
			field("f", 6, frame([]byte("COMMIT"), ref("COMMIT-PROFILE", 1)), 32),
			field("g", 7, frame([]byte("REF"), ref("REF-PROFILE", 1)), 32),
			frame([]byte("h"), []byte{0}, nil, u32(0), u32(0), u64(0), u64(0), []byte{0}, []byte{0}, []byte{0}, []byte{1}),
		}
	}
	boolField := field("ordinary", 3, frame([]byte("BOOL")), 16)
	registry := frame([]byte("DRWA/PUBLIC_DATA_SCHEMA_REGISTRY/v1"), []byte("FIXTURE-REGISTRY"), u64(1),
		frame(schema("MAIN", 1, fields(1)...), schema("MAIN", 2, append(fields(2), field("i", 3, frame([]byte("BOOL")), 16))...),
			schema("NESTED", 1, boolField), schema("NESTED", 2, boolField)),
		frame(profile("DRWA/PUBLIC_COMMITMENT_PROFILE/v1", "COMMIT-PROFILE", "COMMIT", "FIXTURE-COMMIT-RULE")),
		frame(profile("DRWA/PUBLIC_REFERENCE_PROFILE/v1", "REF-PROFILE", "REF", "FIXTURE-REF-RULE")),
		frame(frame(ref("MAIN", 1), ref("MAIN", 2))))
	construction := frame([]byte("FIXTURE-DESCRIPTOR"), []byte{4}, []byte("FIXTURE-CONTRACT"), frame([]byte("fixture.producer")), frame([]byte("fixture.consumer")))
	var codecs [][]byte
	for _, id := range []string{"BOOL", "COMMIT", "ENUM", "FIXED", "REF", "STRUCT", "UINT"} {
		codecs = append(codecs, frame([]byte(id), []byte("FIXTURE-CODEC"), frame([]byte("fixture.codec"))))
	}
	// Rule identities are opaque fixture declarations; the registry does not
	// interpret public rule parameters or any root/authority rules.
	rules := frame(frame([]byte("FIXTURE-COMMIT-RULE"), []byte{8}, []byte("FIXTURE-RULE"), frame([]byte("fixture.rule")), nil),
		frame([]byte("FIXTURE-REF-RULE"), []byte{9}, []byte("FIXTURE-RULE"), frame([]byte("fixture.rule")), nil))
	catalogue := frame([]byte("DRWA/M8_NORMATIVE_CATALOGUE/v1"), []byte("FIXTURE-CATALOGUE"), u64(1), frame(construction), frame(codecs...), rules)
	bounds := drwa.M8PublicRegistryBounds{M8StaticPublicBounds: drwa.M8StaticPublicBounds{
		RegistryBytes: len(registry), CatalogueBytes: len(catalogue), Schemas: 4, FieldsPerSchema: 9, EnumMembers: 2,
		CommitmentProfiles: 1, ReferenceProfiles: 1, CompatibilityEdges: 1, Constructions: 1, Codecs: 7, CatalogueRules: 2,
		SymbolsPerEntry: 1, IDBytes: 64, DescriptorBytes: 512, SymbolBytes: 64}, DescriptorDepth: 2, DescriptorGraphNodes: 4}
	from, to := drwa.M8PublicReference{ID: "MAIN", Version: 1}, drwa.M8PublicReference{ID: "MAIN", Version: 2}
	req := bindingRequest{Operation: "m8_public_registry", M8Registry: &m8RegistryRequest{Registry: registry, Catalogue: catalogue, Bounds: bounds, Schema: from, CompareTo: &to}}
	raw, err := json.Marshal(req)
	require.NoError(t, err)
	var wire bytes.Buffer
	require.NoError(t, bind(bytes.NewReader(raw), &wire))
	var got m8RegistryResult
	require.NoError(t, json.Unmarshal(wire.Bytes(), &got))
	require.Equal(t, "development_structural_readback_not_release_acceptance", got.Disposition)
	require.Equal(t, sha256.Sum256(registry), got.Descriptor.RegistryDigest)
	require.Equal(t, sha256.Sum256(catalogue), got.Descriptor.CatalogueDigest)
	require.Equal(t, from, got.Descriptor.Schema.Identity)
	require.Equal(t, drwa.M8PublicReference{ID: "FIXTURE-REGISTRY", Version: 1}, got.Descriptor.Registry)
	require.Equal(t, "FIXTURE-DESCRIPTOR", got.Descriptor.Construction.ID)
	require.Equal(t, []string{"fixture.consumer"}, got.Descriptor.Construction.ConsumerSymbols)
	require.Equal(t, 8, len(got.Descriptor.Schema.Fields))
	require.Equal(t, []string{"A"}, got.Descriptor.Schema.Fields[0].Type.EnumIDs)
	require.Equal(t, []byte{16}, got.Descriptor.Schema.Fields[1].Type.MaximumMagnitude)
	require.Equal(t, uint64(8), got.Descriptor.Schema.Fields[3].Type.WidthBytes)
	require.True(t, got.Descriptor.Schema.Fields[7].Prohibited)
	require.Equal(t, &drwa.M8PublicCompatibilityReadback{From: from, To: to, Declared: true, StructuralInclusion: true}, got.Compatibility)
	owner, err := drwa.ConstructM8PublicRegistry(registry, catalogue, bounds)
	require.NoError(t, err)
	first, ok := owner.SchemaReadback(from)
	require.True(t, ok)
	first.Schema.Fields[0].Type.EnumIDs[0] = "caller-only"
	first.Schema.Fields[1].Type.MaximumMagnitude[0] = 0
	first.Schema.Fields[4].Type.Reference.ID = "caller-only"
	first.Construction.ConsumerSymbols[0] = "caller-only"
	again, ok := owner.SchemaReadback(from)
	require.True(t, ok)
	require.Equal(t, got.Descriptor, again)
	require.Equal(t, drwa.M8PublicCompatibilityReadback{From: to, To: from}, owner.CompatibilityReadback(to, from))
	req.M8Registry.Schema = to
	req.M8Registry.CompareTo = nil
	raw, err = json.Marshal(req)
	require.NoError(t, err)
	wire.Reset()
	require.NoError(t, bind(bytes.NewReader(raw), &wire))
	got = m8RegistryResult{}
	require.NoError(t, json.Unmarshal(wire.Bytes(), &got))
	require.Equal(t, to, got.Descriptor.Schema.Identity)
	require.Len(t, got.Descriptor.Schema.Fields, 9)
	require.Nil(t, got.Compatibility)

	// The exact independently encoded bytes also supply the typed public
	// declaration oracle. Construction must reproduce them byte for byte.
	parameters := frame(
		frame([]byte("a"), []byte{1}, []byte("A")),
		frame([]byte("b"), []byte{2}, []byte{1, 0}),
		frame([]byte("c"), []byte{3}, []byte{1}),
		frame([]byte("d"), []byte{4}, frame([]byte("A"), []byte("B"))),
		frame([]byte("e"), []byte{5}, []byte("DETACHED")))
	constructedRules := frame(frame([]byte("FIXTURE-COMMIT-RULE"), []byte{8}, []byte("FIXTURE-RULE"), frame([]byte("fixture.rule")), parameters),
		frame([]byte("FIXTURE-REF-RULE"), []byte{9}, []byte("FIXTURE-RULE"), frame([]byte("fixture.rule")), nil))
	constructedCatalogue := frame([]byte("DRWA/M8_NORMATIVE_CATALOGUE/v1"), []byte("FIXTURE-CATALOGUE"), u64(1), frame(construction), frame(codecs...), constructedRules)
	constructionRegistryBounds := bounds
	constructionRegistryBounds.CatalogueBytes = len(constructedCatalogue)
	data, err := drwa.ReadM8StaticPublicData(registry, constructedCatalogue, constructionRegistryBounds.M8StaticPublicBounds)
	require.NoError(t, err)
	declaration := drwa.M8PublicMemberDeclaration{Data: data, PublicRules: []drwa.M8PublicCatalogueRuleDeclaration{
		{ID: "FIXTURE-COMMIT-RULE", Kind: 8, NativeContractID: "FIXTURE-RULE", OwnerSymbols: []string{"fixture.rule"},
			Parameters: []drwa.M8PublicParameterDeclaration{
				{ID: "a", Kind: 1, Value: []byte("A")}, {ID: "b", Kind: 2, Value: []byte{1, 0}},
				{ID: "c", Kind: 3, Value: []byte{1}}, {ID: "d", Kind: 4, IDs: []string{"A", "B"}},
				{ID: "e", Kind: 5, Value: []byte("DETACHED")},
			}},
		{ID: "FIXTURE-REF-RULE", Kind: 9, NativeContractID: "FIXTURE-RULE", OwnerSymbols: []string{"fixture.rule"}},
	}}
	constBounds := drwa.M8PublicCatalogueConstructionBounds{M8PublicRegistryBounds: constructionRegistryBounds, ParametersPerRule: 5, ParameterValueBytes: 32}
	req.M8Registry = &m8RegistryRequest{Bounds: constructionRegistryBounds, Schema: from, CompareTo: &to, Declaration: &declaration, ConstructionBounds: &constBounds}
	raw, err = json.Marshal(req)
	require.NoError(t, err)
	wire.Reset()
	require.NoError(t, bind(bytes.NewReader(raw), &wire))
	got = m8RegistryResult{}
	require.NoError(t, json.Unmarshal(wire.Bytes(), &got))
	require.NotNil(t, got.ConstructedMembers)
	require.Equal(t, registry, got.ConstructedMembers.Registry)
	require.Equal(t, constructedCatalogue, got.ConstructedMembers.Catalogue)
	require.Equal(t, &declaration, got.PublicDeclaration)
	again.CatalogueDigest = sha256.Sum256(constructedCatalogue)
	require.Equal(t, again, got.Descriptor)
	require.Equal(t, &drwa.M8PublicCompatibilityReadback{From: from, To: to, Declared: true, StructuralInclusion: true}, got.Compatibility)

	// Ordinary native readback of those same exact public members: the
	// existing command does not need a second declaration from its caller.
	req.M8Registry = &m8RegistryRequest{Registry: registry, Catalogue: constructedCatalogue, Bounds: constructionRegistryBounds,
		Schema: from, CompareTo: &to, ConstructionBounds: &constBounds}
	raw, err = json.Marshal(req)
	require.NoError(t, err)
	wire.Reset()
	require.NoError(t, bind(bytes.NewReader(raw), &wire))
	got = m8RegistryResult{}
	require.NoError(t, json.Unmarshal(wire.Bytes(), &got))
	require.Nil(t, got.ConstructedMembers)
	require.Equal(t, &declaration, got.PublicDeclaration)
	require.Equal(t, again, got.Descriptor)
	// Only the independent ordinary UINT display representation is associated
	// here; arbitrary missing fixture IDs remain unavailable. Hash and URI
	// candidate descriptors are descriptive only, never rule qualification.
	selection := drwa.M8OrdinaryMetadataSelection{Royalties: "b", Hash: "f", URIs: "g", Attributes: "not-selected-in-fixture"}
	req.M8Registry.OrdinaryMetadata = &selection
	raw, err = json.Marshal(req)
	require.NoError(t, err)
	wire.Reset()
	require.NoError(t, bind(bytes.NewReader(raw), &wire))
	got = m8RegistryResult{}
	require.NoError(t, json.Unmarshal(wire.Bytes(), &got))
	require.NotNil(t, got.OrdinaryMetadata)
	metadata := got.OrdinaryMetadata
	require.Equal(t, from, metadata.Schema)
	require.Equal(t, "github.com/multiversx/mx-chain-core-go/data/esdt.MetaData", metadata.NativeDTO)
	require.Equal(t, "github.com/multiversx/mx-chain-go/node.(*Node).GetESDTData", metadata.DetailReader)
	require.Equal(t, "github.com/multiversx/mx-chain-go/node.(*Node).GetAllESDTTokens", metadata.ListReader)
	require.Equal(t, "github.com/multiversx/mx-chain-go/api/groups.buildTokenDataApiResponse", metadata.DisplayOwner)
	require.Len(t, metadata.NativeProducers, 8)
	require.Equal(t, "ESDTNFTCreate", metadata.NativeProducers[0].Operation)
	require.Equal(t, "github.com/multiversx/mx-chain-vm-common-go/builtInFunctions.(*esdtNFTCreate).ProcessBuiltinFunction", metadata.NativeProducers[0].OwnerSymbol)
	require.Equal(t, "Creator", string(metadata.NativeProducers[0].Fields[1]))
	require.Nil(t, metadata.NativeWireMeasurement)
	require.Nil(t, metadata.PublicDisclosure)
	require.Nil(t, metadata.PublicName)
	require.Equal(t, uint64(10000), metadata.NativeRoyaltyDomain.Maximum)
	require.Equal(t, 2, metadata.NativeRoyaltyDomain.MaximumProtobufValueBytes)
	require.Equal(t, 3, metadata.NativeRoyaltyDomain.MaximumProtobufFieldBytes)
	require.True(t, metadata.NativeRoyaltyDomain.ZeroOmittedInProtobuf)
	require.Equal(t, sha256.Sum256(registry), metadata.RegistryDigest)
	require.Equal(t, sha256.Sum256(constructedCatalogue), metadata.CatalogueDigest)
	for i, expected := range []struct {
		field, native, display, id, disposition string
		index                                   int
	}{
		{"Name", "[]byte", "string", "", "unselected", -1},
		{"Creator", "[]byte", "string", "", "unselected", -1},
		{"Royalties", "uint32", "string", "b", "candidate_descriptor_only", 1},
		{"Hash", "[]byte", "[]byte", "f", "candidate_descriptor_only", 5},
		{"Attributes", "[]byte", "[]byte", "not-selected-in-fixture", "selected_field_not_present", -1},
		{"URIs", "[][]byte", "[][]byte", "g", "candidate_descriptor_only", 6},
	} {
		field := metadata.Fields[i]
		require.Equal(t, expected.field, string(field.Native.Field))
		require.Equal(t, expected.native, field.Native.NativeType)
		require.Equal(t, expected.display, field.Native.DisplayType)
		require.Equal(t, expected.id, field.SelectedFieldID)
		require.Equal(t, expected.disposition, field.Disposition)
		if expected.index < 0 {
			require.Nil(t, field.Descriptor)
		} else {
			require.Equal(t, &got.Descriptor.Schema.Fields[expected.index], field.Descriptor)
		}
	}
	require.Equal(t, "UINT", metadata.Fields[2].DeclaredCodec.ID)
	require.Equal(t, []string{"fixture.codec"}, metadata.Fields[2].DeclaredCodec.OwnerSymbols)
	require.Equal(t, "COMMIT", metadata.Fields[3].DeclaredCodec.ID)
	require.Equal(t, drwa.M8PublicReference{ID: "COMMIT-PROFILE", Version: 1}, metadata.Fields[3].DeclaredProfile.Identity)
	require.Equal(t, "FIXTURE-COMMIT-RULE", metadata.Fields[3].DeclaredProfile.RuleID)
	require.Equal(t, uint8(8), metadata.Fields[3].DeclaredRuleKind)
	require.Equal(t, "REF", metadata.Fields[5].DeclaredCodec.ID)
	require.Equal(t, drwa.M8PublicReference{ID: "REF-PROFILE", Version: 1}, metadata.Fields[5].DeclaredProfile.Identity)
	require.Equal(t, "FIXTURE-REF-RULE", metadata.Fields[5].DeclaredProfile.RuleID)
	require.Equal(t, uint8(9), metadata.Fields[5].DeclaredRuleKind)
	require.Nil(t, metadata.Fields[0].DeclaredCodec)
	require.Nil(t, metadata.Fields[2].DeclaredProfile)
	require.Equal(t, uint32(4), metadata.Fields[2].Native.Protobuf.Number)
	require.Equal(t, "varint", metadata.Fields[2].Native.Protobuf.Encoding)
	require.Equal(t, "royalties", metadata.Fields[2].Native.JSON.Name)
	require.Equal(t, uint32(6), metadata.Fields[5].Native.Protobuf.Number)
	require.True(t, metadata.Fields[5].Native.Protobuf.Repeated)
	require.Equal(t, "base64-string-array", metadata.Fields[5].Native.JSON.Encoding)
	require.True(t, metadata.Fields[5].Native.JSON.NullableElements)
	detached, present := owner.OrdinaryMetadataReadback(from, selection)
	require.True(t, present)
	detached.Fields[2].DeclaredCodec.OwnerSymbols[0] = "caller-only"
	againReadback, present := owner.OrdinaryMetadataReadback(from, selection)
	require.True(t, present)
	require.Equal(t, []string{"fixture.codec"}, againReadback.Fields[2].DeclaredCodec.OwnerSymbols)
	_, present = owner.OrdinaryMetadataReadback(drwa.M8PublicReference{ID: "MAIN", Version: 3}, selection)
	require.False(t, present)

	// Native-wire measurement operates on explicit independent raw maxima;
	// the generic fixture descriptors are not asserted to supply these limits.
	wireBounds := esdtmetadata.NativeMetadataWireBounds{Nonce: 1, NameBytes: 14, CreatorBytes: 32, Royalties: 10000, AttributesBytes: 35}
	selection.NativeWireBounds = &wireBounds
	req.M8Registry.OrdinaryMetadata = &selection
	raw, err = json.Marshal(req)
	require.NoError(t, err)
	wire.Reset()
	require.NoError(t, bind(bytes.NewReader(raw), &wire))
	got = m8RegistryResult{}
	require.NoError(t, json.Unmarshal(wire.Bytes(), &got))
	require.NotNil(t, got.OrdinaryMetadata)
	measurement := got.OrdinaryMetadata.NativeWireMeasurement
	require.NotNil(t, measurement)
	require.True(t, measurement.Representable)
	require.Equal(t, wireBounds, measurement.Bounds)
	require.Equal(t, uint64(92), measurement.Size.Total)
	wireBounds.NameBytes = 0
	require.Equal(t, uint64(14), measurement.Bounds.NameBytes)
	// Restore the previous selection for the other readback roots.
	selection.NativeWireBounds = nil

	// Owner selected the public disclosure semantic direction, not these
	// inert codec-vector values or the generic structural fixture schema.
	publicVector := []byte("abc")
	selection.PublicDisclosure = &drwa.M8OrdinaryPublicDisclosureInput{Revision: 0x0102030405060708, PublishedDocument: publicVector}
	req.M8Registry.OrdinaryMetadata = &selection
	raw, err = json.Marshal(req)
	require.NoError(t, err)
	wire.Reset()
	require.NoError(t, bind(bytes.NewReader(raw), &wire))
	got = m8RegistryResult{}
	require.NoError(t, json.Unmarshal(wire.Bytes(), &got))
	require.NotNil(t, got.OrdinaryMetadata)
	material := got.OrdinaryMetadata.PublicDisclosure
	require.NotNil(t, material)
	require.Equal(t, uint64(0x0102030405060708), material.Revision)
	require.Equal(t, uint64(3), material.PublishedByteCount)
	require.Equal(t, []byte{0x0a, 0x08, 1, 2, 3, 4, 5, 6, 7, 8}, material.NativeAttributes)
	require.Equal(t, "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad", hex.EncodeToString(material.PublishedByteIdentity[:]))
	require.NotContains(t, wire.String(), "PublishedDocument")
	publicVector[0] = 'z'
	require.Equal(t, "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad", hex.EncodeToString(material.PublishedByteIdentity[:]))
	selection.PublicDisclosure = nil

	// Explicit enum identity to exact native label bytes, not an actual
	// programme name or a qualification of the generic fixture codec.
	selection.Name = "a"
	selection.PublicName = &drwa.M8OrdinaryPublicNameInput{
		Labels:     []esdtmetadata.NativeLabelEntry{{ID: "A", Value: []byte("Example A ")}},
		SelectedID: "A",
	}
	req.M8Registry.OrdinaryMetadata = &selection
	raw, err = json.Marshal(req)
	require.NoError(t, err)
	wire.Reset()
	require.NoError(t, bind(bytes.NewReader(raw), &wire))
	got = m8RegistryResult{}
	require.NoError(t, json.Unmarshal(wire.Bytes(), &got))
	require.NotNil(t, got.OrdinaryMetadata)
	name := got.OrdinaryMetadata.PublicName
	require.NotNil(t, name)
	require.True(t, name.Compiled)
	require.True(t, name.SelectionFound)
	require.True(t, name.DeclaredEnumIDsMatch)
	require.Equal(t, []string{"A"}, name.EnumIDs)
	require.Equal(t, "A", name.SelectedID)
	require.Equal(t, []byte("Example A "), name.NativeValue)
	require.Equal(t, uint64(10), name.MaximumValueBytes)
	require.Equal(t, uint64(12), name.MaximumFieldBytes)

	require.Nil(t, name.Comparison)
	selection.PublicName.CompareTo = &drwa.M8OrdinaryPublicNameComparisonInput{
		Schema: to, FieldID: "a", Labels: []esdtmetadata.NativeLabelEntry{
			{ID: "B", Value: []byte("Example-B")}, {ID: "A", Value: []byte("Example A ")},
		},
	}
	raw, err = json.Marshal(req)
	require.NoError(t, err)
	wire.Reset()
	require.NoError(t, bind(bytes.NewReader(raw), &wire))
	got = m8RegistryResult{}
	require.NoError(t, json.Unmarshal(wire.Bytes(), &got))
	comparison := got.OrdinaryMetadata.PublicName.Comparison
	require.Equal(t, &drwa.M8OrdinaryPublicNameComparison{From: from, To: to, FromEnumIDsMatch: true, ToEnumIDsMatch: true, Compared: true, NativeValueInclusion: true}, comparison)

	// The same enum-ID shapes do not establish inclusion if the existing
	// native value is changed. No whole-schema edge is inferred.
	selection.PublicName.CompareTo.Labels[1].Value = []byte("changed")
	compareReadback, present := owner.OrdinaryMetadataReadback(from, selection)
	require.True(t, present)
	require.True(t, compareReadback.PublicName.Comparison.Compared)
	require.False(t, compareReadback.PublicName.Comparison.NativeValueInclusion)
	selection.PublicName.CompareTo.FieldID = ""
	compareReadback, present = owner.OrdinaryMetadataReadback(from, selection)
	require.True(t, present)
	require.True(t, compareReadback.PublicName.Comparison.FromEnumIDsMatch)
	require.False(t, compareReadback.PublicName.Comparison.ToEnumIDsMatch)
	require.False(t, compareReadback.PublicName.Comparison.Compared)
	selection.PublicName.CompareTo.Schema.Version = 3
	compareReadback, present = owner.OrdinaryMetadataReadback(from, selection)
	require.True(t, present)
	require.False(t, compareReadback.PublicName.Comparison.ToEnumIDsMatch)
	selection.PublicName.CompareTo = nil

	other, present := owner.OrdinaryMetadataReadback(to, selection)
	require.True(t, present)
	require.True(t, other.PublicName.Compiled)
	require.False(t, other.PublicName.DeclaredEnumIDsMatch)
	selection.Name = ""
	other, present = owner.OrdinaryMetadataReadback(from, selection)
	require.True(t, present)
	require.False(t, other.PublicName.DeclaredEnumIDsMatch)
	selection.PublicName.SelectedID = "B"
	other, present = owner.OrdinaryMetadataReadback(from, selection)
	require.True(t, present)
	require.False(t, other.PublicName.SelectionFound)
	require.Nil(t, other.PublicName.NativeValue)
	selection.PublicName.Labels = nil
	other, present = owner.OrdinaryMetadataReadback(from, selection)
	require.True(t, present)
	require.False(t, other.PublicName.Compiled)
	selection.PublicName = nil

	// Bootstrap definition fields are independent native fields, not the
	// nonce Name or a new actual programme label selection.
	require.Nil(t, got.BootstrapPublicLabels)
	req.M8Registry.BootstrapPublicLabels = &systemSmartContracts.M8BootstrapPublicLabelsInput{
		TokenName:  systemSmartContracts.M8BootstrapLabelInput{Labels: []esdtmetadata.NativeLabelEntry{{ID: "A", Value: []byte("Alpha")}}, SelectedID: "A"},
		TickerName: systemSmartContracts.M8BootstrapLabelInput{Labels: []esdtmetadata.NativeLabelEntry{{ID: "B", Value: []byte("XYZ01")}}, SelectedID: "B"},
	}
	raw, err = json.Marshal(req)
	require.NoError(t, err)
	wire.Reset()
	require.NoError(t, bind(bytes.NewReader(raw), &wire))
	got = m8RegistryResult{}
	require.NoError(t, json.Unmarshal(wire.Bytes(), &got))
	bootstrap := got.BootstrapPublicLabels
	require.NotNil(t, bootstrap)
	require.True(t, bootstrap.TokenName.NativeGrammarMatches)
	require.Equal(t, []byte("Alpha"), bootstrap.TokenName.SelectedValue)
	require.True(t, bootstrap.TickerName.NativeGrammarMatches)
	require.Equal(t, []byte("XYZ01"), bootstrap.TickerName.SelectedValue)
	require.Equal(t, uint64(7), bootstrap.TokenName.MaximumNativeFieldBytes)
	require.Equal(t, uint64(7), bootstrap.TickerName.MaximumNativeFieldBytes)
	require.Nil(t, bootstrap.EffectiveMaxTokenNameLength)
	require.Nil(t, bootstrap.NameEffectiveMaximumMatches)
	req.M8Registry.BootstrapPublicLabels = nil

	// Explicit publication reference mappings are detached candidate bytes,
	// not an approved reference origin, URL rule or real publication.
	require.Nil(t, got.OrdinaryMetadata.PublicReferences)
	one := esdtmetadata.PublicationReferenceID{ID: "DOC", Version: 1}
	two := esdtmetadata.PublicationReferenceID{ID: "DOC", Version: 2}
	selection.PublicReferences = &drwa.M8OrdinaryPublicReferenceInput{
		Entries: []esdtmetadata.PublicationReferenceEntry{
			{Reference: one, NativeURI: []byte("https://example.invalid/v1")},
			{Reference: two, NativeURI: []byte("https://example.invalid/version-two")},
		},
		Selected: []esdtmetadata.PublicationReferenceID{two, one},
	}
	req.M8Registry.OrdinaryMetadata = &selection
	raw, err = json.Marshal(req)
	require.NoError(t, err)
	wire.Reset()
	require.NoError(t, bind(bytes.NewReader(raw), &wire))
	got = m8RegistryResult{}
	require.NoError(t, json.Unmarshal(wire.Bytes(), &got))
	references := got.OrdinaryMetadata.PublicReferences
	require.NotNil(t, references)
	require.True(t, references.Compiled)
	require.True(t, references.SelectionFound)
	require.Equal(t, &drwa.M8PublicReference{ID: "REF-PROFILE", Version: 1}, references.DeclaredReferenceProfile)
	require.Equal(t, [][]byte{[]byte("https://example.invalid/version-two"), []byte("https://example.invalid/v1")}, references.Native.URIs)
	require.Equal(t, uint64(65), references.Native.SelectedNativeFieldBytes)
	selection.PublicReferences.Selected = []esdtmetadata.PublicationReferenceID{{ID: "DOC", Version: 3}}
	referenced, present := owner.OrdinaryMetadataReadback(from, selection)
	require.True(t, present)
	require.True(t, referenced.PublicReferences.Compiled)
	require.False(t, referenced.PublicReferences.SelectionFound)
	require.Empty(t, referenced.PublicReferences.Native.URIs)
	selection.PublicReferences.Entries = nil
	selection.URIs = ""
	referenced, present = owner.OrdinaryMetadataReadback(from, selection)
	require.True(t, present)
	require.False(t, referenced.PublicReferences.Compiled)
	require.Nil(t, referenced.PublicReferences.DeclaredReferenceProfile)
	selection.PublicReferences = nil
	selection.URIs = "g"

	// Detached creator conversion measures a candidate configuration without
	// returning either the native or displayed creator identity.
	require.Nil(t, got.OrdinaryMetadata.CreatorMeasurement)
	selection.CreatorMeasurement = &drwa.M8OrdinaryCreatorInput{
		Converter:     config.PubkeyConfig{Type: "bech32", Length: 4, Hrp: "erd"},
		NativeCreator: []byte{1, 2, 3, 4},
	}
	req.M8Registry.OrdinaryMetadata = &selection
	raw, err = json.Marshal(req)
	require.NoError(t, err)
	wire.Reset()
	require.NoError(t, bind(bytes.NewReader(raw), &wire))
	got = m8RegistryResult{}
	require.NoError(t, json.Unmarshal(wire.Bytes(), &got))
	creator := got.OrdinaryMetadata.CreatorMeasurement
	require.NotNil(t, creator)
	require.True(t, creator.ConverterAvailable)
	require.Equal(t, esdtmetadata.CreatorWireMaterial{
		ConfiguredWidth: 4, NativeValueBytes: 4, NativeFieldBytes: 6,
		DisplayBytes: 17, MatchesConfiguredWidth: true, Encoded: true, RoundTrip: true,
	}, creator.Native)
	creatorJSON, err := json.Marshal(creator)
	require.NoError(t, err)
	require.NotContains(t, string(creatorJSON), "AQIDBA==")
	require.NotContains(t, string(creatorJSON), "erd1")
	selection.CreatorMeasurement.Converter.Length = 0
	creatorResult, present := owner.OrdinaryMetadataReadback(from, selection)
	require.True(t, present)
	require.NotNil(t, creatorResult.CreatorMeasurement)
	require.False(t, creatorResult.CreatorMeasurement.ConverterAvailable)
	require.Equal(t, esdtmetadata.CreatorWireMaterial{}, creatorResult.CreatorMeasurement.Native)
	selection.CreatorMeasurement = nil

	// The generic test descriptor below is not an adopted public output
	// schema. Join only explicit ordinary source fields; source facts and
	// candidate descriptor identities remain separate from policy.
	for _, tc := range []struct {
		kind   txpublic.Kind
		fields map[string]string
		count  int
	}{
		{txpublic.Log, map[string]string{"Address": "b"}, 2},
		{txpublic.Event, map[string]string{"Identifier": "f", "Data": "g", "Topics": "missing"}, 5},
		{txpublic.Receipt, map[string]string{"Value": "b", "Data": "missing"}, 4},
	} {
		req.M8Registry.OrdinaryOutput = &drwa.M8OrdinaryOutputSelection{Source: tc.kind, Fields: tc.fields}
		raw, err = json.Marshal(req)
		require.NoError(t, err)
		wire.Reset()
		require.NoError(t, bind(bytes.NewReader(raw), &wire))
		got = m8RegistryResult{}
		require.NoError(t, json.Unmarshal(wire.Bytes(), &got))
		out := got.OrdinaryOutput
		require.NotNil(t, out)
		require.Equal(t, tc.kind, out.Source)
		require.Equal(t, from, out.Schema)
		require.Equal(t, sha256.Sum256(registry), out.RegistryDigest)
		require.Equal(t, sha256.Sum256(constructedCatalogue), out.CatalogueDigest)
		require.Len(t, out.Fields, tc.count)
		for _, field := range out.Fields {
			id := tc.fields[field.Native.Name]
			require.Equal(t, id, field.SelectedFieldID)
			if id == "" {
				require.Equal(t, "unselected", field.Disposition)
				require.Nil(t, field.Descriptor)
			} else if id == "missing" {
				require.Equal(t, "selected_field_not_present", field.Disposition)
				require.Nil(t, field.Descriptor)
			} else {
				require.Equal(t, "candidate_descriptor_only", field.Disposition)
				require.NotNil(t, field.Descriptor)
				require.Equal(t, id, field.Descriptor.ID)
				require.NotNil(t, field.DeclaredCodec)
			}
		}
		if tc.kind == txpublic.Log {
			require.Empty(t, out.MetadataEventSources)
			require.Empty(t, out.OrdinaryShardReceiptSources)
		}
		if tc.kind == txpublic.Log || tc.kind == txpublic.Event {
			require.Equal(t, txpublic.LogPersistenceOwner, out.NativeLogPersistenceOwner)
		} else {
			require.Empty(t, out.NativeLogPersistenceOwner)
		}
		if tc.kind == txpublic.Event {
			require.Len(t, out.MetadataEventSources, 8)
			require.Equal(t, "ESDTNFTCreate", out.MetadataEventSources[0].Operation)
			require.Equal(t, "serialized-native-esdt-record", out.MetadataEventSources[0].AdditionalTopics[0].Role)
			require.Empty(t, out.OrdinaryShardReceiptSources)
			require.Equal(t, uint8(8), out.Fields[1].DeclaredRuleKind)
			require.Equal(t, uint8(9), out.Fields[3].DeclaredRuleKind)
			require.Equal(t, "additionalData", out.Fields[4].Native.JSONTag)
		}
		if tc.kind == txpublic.Receipt {
			require.Len(t, out.OrdinaryShardReceiptSources, 2)
			require.Equal(t, "ordinary-returned-gas-value", out.OrdinaryShardReceiptSources[1].ValueSource)
			require.Empty(t, out.MetadataEventSources)
			require.Equal(t, "integer-or-null", out.Fields[0].Native.DisplayEncoding)
			require.Equal(t, "sender", out.Fields[1].Native.JSONTag)
			require.Equal(t, "lowercase-hex", out.Fields[3].Native.Conversion)
		}
	}
	// Ordinary source-selection mistakes remain distinguishable, not silently
	// treated as selected facts. No native state or security operation.
	_, present = owner.OrdinaryOutputReadback(from, drwa.M8OrdinaryOutputSelection{Source: "other"})
	require.False(t, present)
	_, present = owner.OrdinaryOutputReadback(from, drwa.M8OrdinaryOutputSelection{Source: txpublic.Receipt, Fields: map[string]string{"Identifier": "b"}})
	require.False(t, present)
	_, present = owner.OrdinaryOutputReadback(drwa.M8PublicReference{ID: "MAIN", Version: 3}, drwa.M8OrdinaryOutputSelection{Source: txpublic.Event})
	require.False(t, present)
	req.M8Registry.OrdinaryOutput = &drwa.M8OrdinaryOutputSelection{Source: "other"}
	raw, err = json.Marshal(req)
	require.NoError(t, err)
	wire.Reset()
	require.Error(t, bind(bytes.NewReader(raw), &wire))

	// Ordinary offline request lifecycle: omitted arguments, a caller's
	// mismatched construction selection, a nonexistent version and a closed
	// output writer. No malformed native bytes or security-control tests.
	require.Error(t, readM8Registry(nil, io.Discard))
	valid := *req.M8Registry
	valid.OrdinaryOutput = nil
	valid.OrdinaryMetadata = nil
	missingBounds := valid
	missingBounds.Registry, missingBounds.Catalogue = nil, nil
	missingBounds.Declaration = &declaration
	missingBounds.ConstructionBounds = nil
	require.Error(t, readM8Registry(&missingBounds, io.Discard))
	mismatch := valid
	otherBounds := *valid.ConstructionBounds
	otherBounds.RegistryBytes++
	mismatch.ConstructionBounds = &otherBounds
	require.Error(t, readM8Registry(&mismatch, io.Discard))
	missingVersion := valid
	missingVersion.Schema = drwa.M8PublicReference{ID: "MAIN", Version: 3}
	require.Error(t, readM8Registry(&missingVersion, io.Discard))
	require.Error(t, readM8Registry(&valid, ordinaryClosedOutput{}))

}

type ordinaryClosedOutput struct{}

func (ordinaryClosedOutput) Write([]byte) (int, error) { return 0, io.ErrClosedPipe }
