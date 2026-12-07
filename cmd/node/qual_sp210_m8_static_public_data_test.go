package main

import (
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"os"
	"path/filepath"
	"testing"

	"github.com/multiversx/mx-chain-core-go/data/batch"
	"github.com/multiversx/mx-chain-go/process/drwa"
	"github.com/stretchr/testify/require"
)

// This ordinary positive owner check uses only synthetic public descriptor
// data in detached members; it never selects a release, starts a node, or
// changes the accepted Decision223 fixture.
func TestQualM8OrdinaryStaticPublicDataOwner(t *testing.T) {
	frame := func(fields ...[]byte) []byte {
		t.Helper()
		raw, err := batch.New(fields...).Marshal()
		require.NoError(t, err)
		return raw
	}
	u32 := func(n uint32) []byte { return binary.BigEndian.AppendUint32(nil, n) }
	u64 := func(n uint64) []byte { return binary.BigEndian.AppendUint64(nil, n) }
	list := func(names ...string) []byte {
		var fields [][]byte
		for _, name := range names {
			fields = append(fields, []byte(name))
		}
		return frame(fields...)
	}
	ref := func(id string, version uint64) []byte { return frame([]byte(id), u64(version)) }
	type candidateField struct {
		id       string
		kind     byte
		data     []byte
		expected drwa.M8PublicTypeDescriptor
	}
	fields := []candidateField{
		{"fixture_enum", 1, frame([]byte("FIXTURE-ENUM"), list("A", "B")), drwa.M8PublicTypeDescriptor{Kind: 1, CodecID: "FIXTURE-ENUM", EnumIDs: []string{"A", "B"}}},
		{"fixture_uint", 2, frame([]byte("FIXTURE-UINT"), []byte{0}, []byte{255}), drwa.M8PublicTypeDescriptor{Kind: 2, CodecID: "FIXTURE-UINT", MinimumMagnitude: []byte{0}, MaximumMagnitude: []byte{255}}},
		{"fixture_bool", 3, frame([]byte("FIXTURE-BOOL")), drwa.M8PublicTypeDescriptor{Kind: 3, CodecID: "FIXTURE-BOOL"}},
		{"fixture_fixed", 4, frame([]byte("FIXTURE-FIXED"), []byte("FIXTURE-SHAPE"), u64(8)), drwa.M8PublicTypeDescriptor{Kind: 4, CodecID: "FIXTURE-FIXED", SemanticTypeID: "FIXTURE-SHAPE", WidthBytes: 8}},
		{"fixture_nested", 5, frame([]byte("FIXTURE-STRUCT"), ref("FIXTURE-NESTED", 1)), drwa.M8PublicTypeDescriptor{Kind: 5, CodecID: "FIXTURE-STRUCT", Reference: &drwa.M8PublicReference{ID: "FIXTURE-NESTED", Version: 1}}},
		{"fixture_commitment", 6, frame([]byte("FIXTURE-COMMIT"), ref("FIXTURE-COMMIT-PROFILE", 3)), drwa.M8PublicTypeDescriptor{Kind: 6, CodecID: "FIXTURE-COMMIT", Reference: &drwa.M8PublicReference{ID: "FIXTURE-COMMIT-PROFILE", Version: 3}}},
		{"fixture_reference", 7, frame([]byte("FIXTURE-REF"), ref("FIXTURE-REF-PROFILE", 4)), drwa.M8PublicTypeDescriptor{Kind: 7, CodecID: "FIXTURE-REF", Reference: &drwa.M8PublicReference{ID: "FIXTURE-REF-PROFILE", Version: 4}}},
	}
	var fieldBytes [][]byte
	var expectedFields []drwa.M8PublicFieldDescriptor
	for i, value := range fields {
		indexed, prohibited := byte(0), byte(0)
		if i == 0 {
			indexed = 1
		}
		if i == 6 {
			prohibited = 1
		}
		fieldBytes = append(fieldBytes, frame([]byte(value.id), []byte{value.kind}, value.data, u32(0), u32(2), u64(16), u64(32), []byte{indexed}, []byte{1}, []byte{1}, []byte{prohibited}))
		expectedFields = append(expectedFields, drwa.M8PublicFieldDescriptor{
			ID: value.id, Type: value.expected, MaximumCount: 2, MaximumValueBytes: 16, MaximumFieldBytes: 32,
			Indexed: indexed == 1, Prohibited: prohibited == 1, MutationClass: 1, FreezeAnchor: 1,
		})
	}
	mainSchema := func(version uint64) []byte {
		return frame([]byte("DRWA/PUBLIC_DATA_SCHEMA/v1"), []byte("FIXTURE-METADATA"), u64(version), []byte("FIXTURE-CONSTRUCTION"), []byte{1}, u64(256), frame(fieldBytes...))
	}
	nestedSchema := frame([]byte("DRWA/PUBLIC_DATA_SCHEMA/v1"), []byte("FIXTURE-NESTED"), u64(1), []byte("FIXTURE-NESTED-CONSTRUCTION"), []byte{1}, u64(64), frame(fieldBytes[2]))
	commit := frame([]byte("DRWA/PUBLIC_COMMITMENT_PROFILE/v1"), []byte("FIXTURE-COMMIT-PROFILE"), u64(3), []byte("FIXTURE-CONSTRUCTION"), []byte("FIXTURE-COMMIT-RULE"), []byte("FIXTURE-COMMIT"), u64(32))
	reference := frame([]byte("DRWA/PUBLIC_REFERENCE_PROFILE/v1"), []byte("FIXTURE-REF-PROFILE"), u64(4), []byte("FIXTURE-CONSTRUCTION"), []byte("FIXTURE-REF-RULE"), []byte("FIXTURE-REF"), u64(32))
	edge := frame(ref("FIXTURE-METADATA", 1), ref("FIXTURE-METADATA", 2))
	registry := frame([]byte("DRWA/PUBLIC_DATA_SCHEMA_REGISTRY/v1"), []byte("FIXTURE-REGISTRY"), u64(1),
		frame(mainSchema(1), mainSchema(2), nestedSchema), frame(commit), frame(reference), frame(edge))
	construction := frame([]byte("FIXTURE-CONSTRUCTION"), []byte{1}, []byte("FIXTURE-CONTRACT"), list("fixture.producer"), list("fixture.consumer"))
	codec := frame([]byte("FIXTURE-ENUM"), []byte("FIXTURE-CODEC-CONTRACT"), list("fixture.codec"))
	catalogue := frame([]byte("DRWA/M8_NORMATIVE_CATALOGUE/v1"), []byte("FIXTURE-CATALOGUE"), u64(1), frame(construction), frame(codec), nil)
	root := t.TempDir()
	write := func(name string, data []byte) drwaStartupMember {
		t.Helper()
		path := filepath.Join(root, name)
		require.NoError(t, os.WriteFile(path, data, 0600))
		digest := sha256.Sum256(data)
		return drwaStartupMember{Path: path, SHA256: hex.EncodeToString(digest[:]), Bytes: int64(len(data))}
	}
	regMember, catMember := write("registry.bin", registry), write("catalogue.bin", catalogue)
	memberRef := func(member drwaStartupMember) map[string]any {
		return map[string]any{"sha256": member.SHA256, "bytes": member.Bytes}
	}

	t.Run("publication member description is still a draft", func(t *testing.T) {
		// A publisher's editorial description is not yet the two-field
		// selected member reference until its size and digest are supplied.
		for _, draft := range []map[string]any{
			{"sha256": regMember.SHA256},
			{"sha256": regMember.SHA256, "bytes": "pending"},
			{"sha256": regMember.SHA256, "bytes": regMember.Bytes, "display_name": "Registry"},
		} {
			raw, err := json.Marshal(draft)
			require.NoError(t, err)
			require.False(t, matchesDRWAPublicDataMember(raw, regMember))
		}
		complete, err := json.Marshal(memberRef(regMember))
		require.NoError(t, err)
		require.True(t, matchesDRWAPublicDataMember(complete, regMember))
	})
	profile, err := json.Marshal(map[string]any{"public_schema_registry": memberRef(regMember), "m8_normative_catalogue": memberRef(catMember)})
	require.NoError(t, err)
	profileMember := write("profile.json", profile)
	release, err := json.Marshal(map[string]string{"profile_sha256": profileMember.SHA256})
	require.NoError(t, err)
	releaseMember := write("release.json", release)
	bounds := drwa.M8StaticPublicBounds{
		RegistryBytes: len(registry), CatalogueBytes: len(catalogue),
		Schemas: 3, FieldsPerSchema: 7, EnumMembers: 2, CommitmentProfiles: 1, ReferenceProfiles: 1, CompatibilityEdges: 1,
		Constructions: 2, Codecs: 7, CatalogueRules: 2, SymbolsPerEntry: 2, IDBytes: 64, DescriptorBytes: 512, SymbolBytes: 64,
	}
	got, err := readDRWAStartupPublicDataCandidate(drwaStartupRecordInput{Profile: profileMember, Release: releaseMember}, regMember, catMember, bounds)
	require.NoError(t, err)
	require.Equal(t, sha256.Sum256(registry), got.RegistryDigest)
	require.Equal(t, sha256.Sum256(catalogue), got.CatalogueDigest)
	require.Equal(t, sha256.Sum256(profile), got.ProfileDigest)
	require.Equal(t, sha256.Sum256(release), got.ReleaseDigest)
	require.Equal(t, drwa.M8PublicReference{ID: "FIXTURE-REGISTRY", Version: 1}, got.Data.Registry)
	require.Equal(t, drwa.M8PublicReference{ID: "FIXTURE-CATALOGUE", Version: 1}, got.Data.Catalogue)
	require.Len(t, got.Data.Schemas, 3)
	require.Equal(t, drwa.M8PublicSchemaDescriptor{
		Identity: drwa.M8PublicReference{ID: "FIXTURE-METADATA", Version: 1}, ConstructionID: "FIXTURE-CONSTRUCTION",
		ConstructionKind: 1, MaximumEncodedBytes: 256, Fields: expectedFields,
	}, got.Data.Schemas[0])
	require.Equal(t, expectedFields, got.Data.Schemas[1].Fields)
	require.Equal(t, expectedFields[2:3], got.Data.Schemas[2].Fields)
	require.Equal(t, []drwa.M8PublicProfileDescriptor{{Identity: drwa.M8PublicReference{ID: "FIXTURE-COMMIT-PROFILE", Version: 3}, ConstructionID: "FIXTURE-CONSTRUCTION", RuleID: "FIXTURE-COMMIT-RULE", CodecID: "FIXTURE-COMMIT", MaximumEncodedBytes: 32}}, got.Data.CommitmentProfiles)
	require.Equal(t, []drwa.M8PublicProfileDescriptor{{Identity: drwa.M8PublicReference{ID: "FIXTURE-REF-PROFILE", Version: 4}, ConstructionID: "FIXTURE-CONSTRUCTION", RuleID: "FIXTURE-REF-RULE", CodecID: "FIXTURE-REF", MaximumEncodedBytes: 32}}, got.Data.ReferenceProfiles)
	require.Equal(t, []drwa.M8PublicCompatibilityDescriptor{{From: drwa.M8PublicReference{ID: "FIXTURE-METADATA", Version: 1}, To: drwa.M8PublicReference{ID: "FIXTURE-METADATA", Version: 2}}}, got.Data.CompatibilityEdges)
	require.Equal(t, []drwa.M8PublicConstructionDescriptor{{ID: "FIXTURE-CONSTRUCTION", Kind: 1, NativeContractID: "FIXTURE-CONTRACT", ProducerSymbols: []string{"fixture.producer"}, ConsumerSymbols: []string{"fixture.consumer"}}}, got.Data.Constructions)
	require.Equal(t, []drwa.M8PublicCodecDescriptor{{ID: "FIXTURE-ENUM", NativeContractID: "FIXTURE-CODEC-CONTRACT", OwnerSymbols: []string{"fixture.codec"}}}, got.Data.Codecs)
	require.Zero(t, got.Data.UninterpretedRuleRecords)

	t.Run("compact static report cannot display the complete schema", func(t *testing.T) {
		smaller := bounds
		smaller.FieldsPerSchema = len(expectedFields) - 1
		compact, err := readDRWAStartupPublicDataCandidate(
			drwaStartupRecordInput{Profile: profileMember, Release: releaseMember}, regMember, catMember, smaller)
		require.Error(t, err)
		require.Empty(t, compact)
	})
	t.Run("draft profile awaits publication reference", func(t *testing.T) {
		draft, err := json.Marshal(map[string]any{"public_schema_registry": memberRef(regMember)})
		require.NoError(t, err)
		draftPin := write("draft-profile.json", draft)
		draftRelease, err := json.Marshal(map[string]string{"profile_sha256": draftPin.SHA256})
		require.NoError(t, err)
		draftReleasePin := write("draft-release.json", draftRelease)
		readback, err := readDRWAStartupPublicDataCandidate(
			drwaStartupRecordInput{Profile: draftPin, Release: draftReleasePin}, regMember, catMember, bounds)
		require.Error(t, err)
		require.Empty(t, readback)
	})

	t.Run("explicit empty optional public descriptor sequences", func(t *testing.T) {
		// P1's accepted detached public shape has no commitment profiles,
		// reference profiles, or compatibility edges. Use the existing
		// fixture Boolean descriptor only, with no new field or rule
		// selection, to exercise that ordinary empty-sequence representation
		// through the same actual immutable member owner.
		empty := frame()
		require.Empty(t, empty)
		minimalSchema := frame([]byte("DRWA/PUBLIC_DATA_SCHEMA/v1"),
			[]byte("FIXTURE-METADATA"), u64(1), []byte("FIXTURE-CONSTRUCTION"),
			[]byte{1}, u64(256), frame(fieldBytes[2]))
		minimalRegistry := frame([]byte("DRWA/PUBLIC_DATA_SCHEMA_REGISTRY/v1"),
			[]byte("FIXTURE-REGISTRY"), u64(1), frame(minimalSchema), empty, empty, empty)
		minimalCodec := frame([]byte("FIXTURE-BOOL"),
			[]byte("FIXTURE-CODEC-CONTRACT"), list("fixture.codec"))
		minimalCatalogue := frame([]byte("DRWA/M8_NORMATIVE_CATALOGUE/v1"),
			[]byte("FIXTURE-CATALOGUE"), u64(1), frame(construction), frame(minimalCodec), empty)
		r, c := write("registry-no-optional.bin", minimalRegistry), write("catalogue-no-optional.bin", minimalCatalogue)
		p, err := json.Marshal(map[string]any{"public_schema_registry": memberRef(r), "m8_normative_catalogue": memberRef(c)})
		require.NoError(t, err)
		pin := write("profile-no-optional.json", p)
		releaseBytes, err := json.Marshal(map[string]string{"profile_sha256": pin.SHA256})
		require.NoError(t, err)
		releasePin := write("release-no-optional.json", releaseBytes)
		readback, err := readDRWAStartupPublicDataCandidate(
			drwaStartupRecordInput{Profile: pin, Release: releasePin}, r, c, bounds)
		require.NoError(t, err)
		require.Equal(t, sha256.Sum256(minimalRegistry), readback.RegistryDigest)
		require.Equal(t, sha256.Sum256(minimalCatalogue), readback.CatalogueDigest)
		require.Equal(t, sha256.Sum256(p), readback.ProfileDigest)
		require.Equal(t, sha256.Sum256(releaseBytes), readback.ReleaseDigest)
		require.Equal(t, got.Data.Registry, readback.Data.Registry)
		require.Equal(t, got.Data.Catalogue, readback.Data.Catalogue)
		require.Equal(t, []drwa.M8PublicSchemaDescriptor{{
			Identity:       drwa.M8PublicReference{ID: "FIXTURE-METADATA", Version: 1},
			ConstructionID: "FIXTURE-CONSTRUCTION", ConstructionKind: 1,
			MaximumEncodedBytes: 256, Fields: expectedFields[2:3],
		}}, readback.Data.Schemas)
		require.Nil(t, readback.Data.CommitmentProfiles)
		require.Nil(t, readback.Data.ReferenceProfiles)
		require.Nil(t, readback.Data.CompatibilityEdges)
		require.Equal(t, got.Data.Constructions, readback.Data.Constructions)
		require.Equal(t, []drwa.M8PublicCodecDescriptor{{
			ID: "FIXTURE-BOOL", NativeContractID: "FIXTURE-CODEC-CONTRACT",
			OwnerSymbols: []string{"fixture.codec"},
		}}, readback.Data.Codecs)
		require.Zero(t, readback.Data.UninterpretedRuleRecords)
		// Conditional P1 development selection: the exact public subset of
		// the profile's format schedule, no root or policy values.
		limits := map[string]int{
			"schema_registry_bytes": len(minimalRegistry), "normative_catalogue_bytes": len(minimalCatalogue),
			"catalog_constructions": 1, "catalog_codecs": 1, "catalog_rules": 1, "catalog_symbols_per_entry": 1,
			"registry_schemas": 1, "fields_per_schema": 1, "commitment_profiles": 1, "reference_profiles": 1, "compatibility_edges": 1,
			"descriptor_depth": 1, "descriptor_graph_nodes": 1, "id_bytes": 64, "field_descriptor_bytes": 512, "symbol_bytes": 64,
		}
		selectedProfile, err := json.Marshal(map[string]any{"public_schema_registry": memberRef(r), "m8_normative_catalogue": memberRef(c), "m8_format_limits": limits})
		require.NoError(t, err)
		selectedPin := write("public-format-profile.json", selectedProfile)
		selectedRelease, err := json.Marshal(map[string]string{"profile_sha256": selectedPin.SHA256})
		require.NoError(t, err)
		selectedReleasePin := write("public-format-release.json", selectedRelease)
		identity, reg, err := readDRWAStartupPublicRegistryCandidate(
			drwaStartupRecordInput{Profile: selectedPin, Release: selectedReleasePin}, r, c,
			drwa.M8PublicRegistryBounds{M8StaticPublicBounds: bounds, DescriptorDepth: 2, DescriptorGraphNodes: 2})
		require.NoError(t, err)
		require.Equal(t, readback.RegistryDigest, identity.RegistryDigest)
		require.Equal(t, readback.CatalogueDigest, identity.CatalogueDigest)
		require.Equal(t, sha256.Sum256(selectedProfile), identity.ProfileDigest)
		require.Equal(t, sha256.Sum256(selectedRelease), identity.ReleaseDigest)
		resolved, ok := reg.SchemaReadback(readback.Data.Schemas[0].Identity)
		require.True(t, ok)
		require.Equal(t, readback.Data.Schemas[0], resolved.Schema)
		require.Equal(t, readback.Data.Constructions[0], resolved.Construction)

		t.Run("report schedule awaiting a selected size", func(t *testing.T) {
			draftLimits := make(map[string]int, len(limits))
			for name, value := range limits {
				draftLimits[name] = value
			}
			delete(draftLimits, "symbol_bytes")
			draft, err := json.Marshal(map[string]any{"m8_format_limits": draftLimits})
			require.NoError(t, err)
			got, err := readM8PublicFormatLimits(draft, drwa.M8PublicRegistryBounds{M8StaticPublicBounds: bounds, DescriptorDepth: 2, DescriptorGraphNodes: 2})
			require.Error(t, err)
			require.Empty(t, got)
			complete, err := readM8PublicFormatLimits(selectedProfile, drwa.M8PublicRegistryBounds{M8StaticPublicBounds: bounds, DescriptorDepth: 2, DescriptorGraphNodes: 2})
			require.NoError(t, err)
			require.Equal(t, 64, complete.SymbolBytes)
		})

		// Separate public-only catalogue selection, with the two exact P1
		// parameter bounds. No native rule or root body is supplied.
		limits["catalog_parameters_per_rule"] = 1
		limits["parameter_value_bytes"] = 16
		catalogueProfile, err := json.Marshal(map[string]any{"public_schema_registry": memberRef(r), "m8_normative_catalogue": memberRef(c), "m8_format_limits": limits})
		require.NoError(t, err)
		catalogueProfilePin := write("public-catalogue-profile.json", catalogueProfile)
		catalogueRelease, err := json.Marshal(map[string]string{"profile_sha256": catalogueProfilePin.SHA256})
		require.NoError(t, err)
		catalogueReleasePin := write("public-catalogue-release.json", catalogueRelease)
		catalogueBounds := drwa.M8PublicCatalogueConstructionBounds{M8PublicRegistryBounds: drwa.M8PublicRegistryBounds{
			M8StaticPublicBounds: bounds, DescriptorDepth: 2, DescriptorGraphNodes: 2}, ParametersPerRule: 2, ParameterValueBytes: 32}
		member, decl, err := readDRWAStartupPublicCatalogueCandidate(
			drwaStartupRecordInput{Profile: catalogueProfilePin, Release: catalogueReleasePin}, r, c, catalogueBounds)
		require.NoError(t, err)
		require.Equal(t, readback.Data, decl.Data)
		require.Nil(t, decl.PublicRules)
		require.Equal(t, sha256.Sum256(catalogueProfile), member.ProfileDigest)
		require.Equal(t, sha256.Sum256(catalogueRelease), member.ReleaseDigest)
		require.Equal(t, readback.RegistryDigest, member.RegistryDigest)
		require.Equal(t, readback.CatalogueDigest, member.CatalogueDigest)

		t.Run("publisher files arrive independently", func(t *testing.T) {
			record := drwaStartupRecordInput{Profile: catalogueProfilePin, Release: catalogueReleasePin}
			for _, which := range []string{"profile", "release", "registry", "catalogue"} {
				t.Run(which, func(t *testing.T) {
					draft, registryFile, catalogueFile := record, r, c
					pending := filepath.Join(root, "not-delivered-"+which)
					switch which {
					case "profile":
						draft.Profile.Path = pending
					case "release":
						draft.Release.Path = pending
					case "registry":
						registryFile.Path = pending
					case "catalogue":
						catalogueFile.Path = pending
					}
					static, err := readDRWAStartupPublicDataCandidate(draft, registryFile, catalogueFile, bounds)
					require.Error(t, err)
					require.Empty(t, static)
					identity, reg, err := readDRWAStartupPublicRegistryCandidate(draft, registryFile, catalogueFile, catalogueBounds.M8PublicRegistryBounds)
					require.Error(t, err)
					require.Empty(t, identity)
					require.Nil(t, reg)
					identity, declaration, err := readDRWAStartupPublicCatalogueCandidate(draft, registryFile, catalogueFile, catalogueBounds)
					require.Error(t, err)
					require.Empty(t, identity)
					require.Empty(t, declaration)
				})
			}
			restored, declaration, err := readDRWAStartupPublicCatalogueCandidate(record, r, c, catalogueBounds)
			require.NoError(t, err)
			require.Equal(t, member, restored)
			require.Equal(t, decl, declaration)
		})

		t.Run("publisher has not selected a report schedule", func(t *testing.T) {
			unselected := drwaStartupRecordInput{Profile: pin, Release: releasePin}
			identity, reg, err := readDRWAStartupPublicRegistryCandidate(unselected, r, c, catalogueBounds.M8PublicRegistryBounds)
			require.Error(t, err)
			require.Empty(t, identity)
			require.Nil(t, reg)
			identity, declaration, err := readDRWAStartupPublicCatalogueCandidate(unselected, r, c, catalogueBounds)
			require.Error(t, err)
			require.Empty(t, identity)
			require.Empty(t, declaration)
			// The static publication does not require the later schedule.
			static, err := readDRWAStartupPublicDataCandidate(unselected, r, c, bounds)
			require.NoError(t, err)
			require.Equal(t, readback, static)

			// The selected format schedule still has no separate parameter schedule.
			formatOnly := drwaStartupRecordInput{Profile: selectedPin, Release: selectedReleasePin}
			identity, declaration, err = readDRWAStartupPublicCatalogueCandidate(formatOnly, r, c, catalogueBounds)
			require.Error(t, err)
			require.Empty(t, identity)
			require.Empty(t, declaration)
		})
		t.Run("independent report size", func(t *testing.T) {
			record := drwaStartupRecordInput{Profile: catalogueProfilePin, Release: catalogueReleasePin}
			small := bounds
			small.RegistryBytes = len(minimalRegistry) - 1
			got, err := readDRWAStartupPublicDataCandidate(record, r, c, small)
			require.Error(t, err)
			require.Empty(t, got)
			selected := catalogueBounds
			selected.IDBytes = 8 // too small for the publisher's chosen display labels
			got, registryOwner, err := readDRWAStartupPublicRegistryCandidate(record, r, c, selected.M8PublicRegistryBounds)
			require.Error(t, err)
			require.Nil(t, registryOwner)
			require.Empty(t, got)
			got, declaration, err := readDRWAStartupPublicCatalogueCandidate(record, r, c, selected)
			require.Error(t, err)
			require.Empty(t, got)
			require.Empty(t, declaration)
			selected = catalogueBounds
			selected.ParameterValueBytes = 8
			got, declaration, err = readDRWAStartupPublicCatalogueCandidate(record, r, c, selected)
			require.Error(t, err)
			require.Empty(t, got)
			require.Empty(t, declaration)
		})

	})
}
