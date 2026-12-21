//go:build drwa_d16_qualification

package drwa

import (
	"bytes"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"os"
	"slices"
	"testing"

	"github.com/multiversx/mx-chain-core-go/hashing/blake2b"
	"github.com/multiversx/mx-chain-core-go/marshal"
	"github.com/stretchr/testify/require"
)

// P1 is a candidate representation, not an installed protocol or release.
// Every constructor below is test-only. The codec has no state owner and the
// fixtures have no keys, signatures, credentials or admitting authority.
const m8P1ProposalSHA256 = "ab928bbd27483d5389e100392b25e0054a66fccfdc836abed4a361686fdae3f6"
const m8P1SourceRepinSHA256 = "57538f427699e4dcd3872b072a139b10ff81323b3350b34cb27cd61df4810712"

type m8P1FrameFixture struct {
	t     *testing.T
	codec *registrationRecords
}

func (f m8P1FrameFixture) tuple(fields ...[]byte) []byte {
	f.t.Helper()
	wire, err := f.codec.frameBatch(true, fields...)
	require.NoError(f.t, err)
	// Existing independent expected-byte oracle; no native Batch serialization
	// participates in constructing the expected bytes.
	require.True(f.t, bytes.Equal(qualRecordFrame(fields...), wire), "exact native wire bytes")
	if len(fields) == 0 {
		require.Empty(f.t, wire)
		return nil // P1 nested empty sequence, not an absent outer field.
	}
	decoded, err := registrationBoundedFields(f.codec, wire, len(fields), len(fields), f.codec.maxBytes)
	require.NoError(f.t, err)
	exact, err := f.codec.unframeBatch(true, wire, len(fields))
	require.NoError(f.t, err)
	for i, expected := range fields {
		require.True(f.t, bytes.Equal(expected, decoded[i]), "bounded field %d", i)
		require.True(f.t, bytes.Equal(expected, exact[i]), "exact field %d", i)
	}
	return wire
}

func m8P1U32(n uint32) []byte { return binary.BigEndian.AppendUint32(nil, n) }
func m8P1U64(n uint64) []byte { return binary.BigEndian.AppendUint64(nil, n) }
func m8P1Flag(v bool) []byte {
	if v {
		return []byte{1}
	}
	return []byte{0}
}
func m8P1Strings(values []string) [][]byte {
	out := make([][]byte, len(values))
	for i, v := range values {
		out[i] = []byte(v)
	}
	return out
}

// A digest of fixture bytes, not an authority proof or signing digest.
func (f m8P1FrameFixture) digest(tag string, body []byte) []byte {
	f.t.Helper()
	framed := f.tuple([]byte(tag), body)
	got := f.codec.hasher.Compute(string(framed))
	require.Len(f.t, got, 32)
	require.Equal(f.t, qualA38Hash(qualRecordFrame([]byte(tag), body)), got)
	return got
}

func (f m8P1FrameFixture) roots(doc m8PreparationDocument, catalogue []byte) []byte {
	f.t.Helper()
	var versions, policies [][]byte
	for i, root := range doc.RootSets {
		lineage := uint8(i + 1) // P1 candidate ordinal, not a wire selection.
		require.Equal(f.t, RootLineage(lineage), m8Lineages[root.Lineage])
		// Each field stands for an unresolved policy reference. None names
		// a production predicate, and no resolution/eligibility is attempted.
		unselected := []byte("FIXTURE_UNSELECTED_RULE")
		purposes := f.tuple([]byte(root.Purpose))
		policy := f.tuple([]byte("DRWA/TECHNICAL_ROOT_POLICY/v1"),
			[]byte(root.ID+"-policy"), m8P1U64(root.Version), []byte{lineage}, purposes,
			unselected, unselected, unselected, f.tuple(unselected), f.tuple(unselected), unselected, unselected)

		var members [][]byte
		for j, member := range root.Members {
			// Fixed-width opaque test marker, deliberately not generated, parsed
			// or used as an Ed25519 identity. The fixture handle is not a key.
			marker := make([]byte, 32)
			copy(marker, []byte("DETACHED-OPAQUE-SLOT"))
			marker[30], marker[31] = lineage, byte(j+1)
			class := byte(1)
			if member.Cold {
				class = 2
			}
			members = append(members, f.tuple(marker, []byte{class}))
		}
		policyRef := f.digest("DRWA/TECHNICAL_ROOT_POLICY_HASH/v1", policy)
		body := f.tuple([]byte("DRWA/TECHNICAL_ROOT_VERSION/v1"), []byte{lineage}, []byte(root.ID),
			m8P1U64(root.Version), []byte("ED25519_M_OF_N"), m8P1U64(root.Threshold),
			f.tuple(members...), purposes, nil, nil, policyRef)
		bodyRef := f.digest("DRWA/TECHNICAL_ROOT_VERSION_HASH/v1", body)
		// Compare the proposed pointer *representation* only. No pointer
		// storage key, native writer, root installation or effectivity call.
		pointer := f.tuple([]byte("DRWA/TECHNICAL_ROOT_CURRENT/v1"), []byte{lineage}, []byte(root.ID),
			m8P1U64(root.Version), bodyRef)
		decoded, err := f.codec.unframeBatch(true, pointer, 5)
		require.NoError(f.t, err)
		require.Equal(f.t, bodyRef, decoded[4])
		versions = append(versions, body)
		policies = append(policies, policy)
	}
	require.Len(f.t, versions, 3)
	require.Len(f.t, policies, 3)
	digest := sha256.Sum256(catalogue)
	return f.tuple([]byte("DRWA/M8_GENESIS_ROOT_BUNDLE/v1"),
		f.tuple(versions...), f.tuple(policies...), digest[:])
}

func (f m8P1FrameFixture) schema(schema m8Schema) []byte {
	f.t.Helper()
	fields := slices.Clone(schema.Fields)
	slices.SortFunc(fields, func(a, b m8Field) int { return bytes.Compare([]byte(a.ID), []byte(b.ID)) })
	kind := byte(1)
	if schema.Construction == "detached_coarse_denial" {
		kind = 3
	}
	var frames [][]byte
	for _, field := range fields {
		var descriptor []byte
		var valueType byte
		switch field.Type {
		case "closed_enum":
			valueType = 1
			values := slices.Clone(field.Enum)
			slices.Sort(values)
			descriptor = f.tuple([]byte("FIXTURE_ENUM"), f.tuple(m8P1Strings(values)...))
		case "uint64":
			valueType = 2
			require.NotNil(f.t, field.MaxUnsigned)
			maxMagnitude := bytes.TrimLeft(m8P1U64(*field.MaxUnsigned), "\x00")
			if len(maxMagnitude) == 0 {
				maxMagnitude = []byte{0}
			}
			descriptor = f.tuple([]byte("FIXTURE_UINT"), []byte{0}, maxMagnitude)
		default:
			f.t.Fatalf("unrepresented detached fixture type %s", field.Type)
		}
		mutation, anchor := byte(1), byte(1)
		if kind != 1 {
			anchor = 3
		}
		if field.Mutation == "PROGRAM_ADMIN_MUTABLE" {
			mutation, anchor = 2, 3
		}
		// Minimum count, freeze anchor and aggregate size aren't selected by
		// Decision223: these are only P1 framing examples, never release values.
		frames = append(frames, f.tuple([]byte(field.ID), []byte{valueType}, descriptor,
			m8P1U32(0), m8P1U32(uint32(field.MaxCount)), m8P1U64(field.MaxBytes), m8P1U64(field.MaxBytes),
			m8P1Flag(field.Indexed), []byte{mutation}, []byte{anchor}, m8P1Flag(field.Prohibited)))
	}
	return f.tuple([]byte("DRWA/PUBLIC_DATA_SCHEMA/v1"), []byte(schema.ID), m8P1U64(schema.Version),
		[]byte(schema.Construction), []byte{kind}, m8P1U64(256), f.tuple(frames...))
}

func (f m8P1FrameFixture) publicRegistry(profile m8Profile) ([]byte, []byte) {
	f.t.Helper()
	schemas := slices.Clone(profile.Schemas)
	slices.SortFunc(schemas, func(a, b m8Schema) int { return bytes.Compare([]byte(a.ID), []byte(b.ID)) })
	var records [][]byte
	for _, schema := range schemas {
		records = append(records, f.schema(schema))
	}
	// Distinct positive framing for a declared forward edge. The original
	// Decision223 fixture has no edges, and no additional schema is adopted.
	// This separate detached tuple is not added to the accepted fixture.
	ref1 := f.tuple([]byte(schemas[0].ID), m8P1U64(schemas[0].Version))
	ref2 := f.tuple([]byte(schemas[0].ID), m8P1U64(schemas[0].Version+1))
	_ = f.tuple(ref1, ref2)
	registry := f.tuple([]byte("DRWA/PUBLIC_DATA_SCHEMA_REGISTRY/v1"),
		[]byte(profile.Reference), m8P1U64(profile.Version), f.tuple(records...),
		f.tuple(), f.tuple(), f.tuple()) // no selected commitment, URI or edge.
	// Fixture-only named contracts, not a normative source support claim.
	symbols := f.tuple([]byte("TestQualM8OrdinaryP1Construction"))
	constructions := f.tuple(
		f.tuple([]byte("detached_coarse_denial"), []byte{3}, []byte("FIXTURE_ONLY"), symbols, symbols),
		f.tuple([]byte("detached_metadata"), []byte{1}, []byte("FIXTURE_ONLY"), symbols, symbols))
	codecs := f.tuple(
		f.tuple([]byte("FIXTURE_ENUM"), []byte("FIXTURE_ONLY"), symbols),
		f.tuple([]byte("FIXTURE_UINT"), []byte("FIXTURE_ONLY"), symbols))
	catalogue := f.tuple([]byte("DRWA/M8_NORMATIVE_CATALOGUE/v1"),
		[]byte("FIXTURE-ONLY-CATALOGUE"), m8P1U64(1), constructions, codecs, f.tuple())
	return registry, catalogue
}

// Additional P1 syntax examples absent from Decision223. These are not
// added to that fixture and do not implement or claim native value validation.
func (f m8P1FrameFixture) publicDescriptorExamples() {
	f.t.Helper()
	ref := f.tuple([]byte("FIXTURE-SCHEMA"), m8P1U64(1))
	profileRef := f.tuple([]byte("FIXTURE-PROFILE"), m8P1U64(1))
	for _, shape := range []struct {
		kind byte
		data []byte
	}{
		{3, f.tuple([]byte("FIXTURE_BOOL"))},
		{4, f.tuple([]byte("FIXTURE_FIXED"), []byte("FIXTURE_MARKER"), m8P1U64(8))},
		{5, f.tuple([]byte("FIXTURE_STRUCTURED"), ref)},
		{6, f.tuple([]byte("FIXTURE_COMMITMENT"), profileRef)},
		{7, f.tuple([]byte("FIXTURE_REFERENCE"), profileRef)},
	} {
		_ = f.tuple([]byte("fixture_shape"), []byte{shape.kind}, shape.data,
			m8P1U32(0), m8P1U32(1), m8P1U64(32), m8P1U64(32),
			[]byte{0}, []byte{1}, []byte{3}, []byte{0})
	}
	_ = f.tuple([]byte("fixture_prohibited"), []byte{0}, nil, m8P1U32(0),
		m8P1U32(0), m8P1U64(0), m8P1U64(0), []byte{0}, []byte{0}, []byte{0}, []byte{1})
	// Unresolved profile labels: syntax only, no commitment, URI parser,
	// retrieval, actual accepted public values or chosen domain.
	_ = f.tuple([]byte("DRWA/PUBLIC_COMMITMENT_PROFILE/v1"), []byte("FIXTURE-PROFILE"),
		m8P1U64(1), []byte("FIXTURE-CONSTRUCTION"), []byte("FIXTURE_UNSELECTED_RULE"),
		[]byte("FIXTURE_CODEC"), m8P1U64(32))
	_ = f.tuple([]byte("DRWA/PUBLIC_REFERENCE_PROFILE/v1"), []byte("FIXTURE-PROFILE"),
		m8P1U64(1), []byte("FIXTURE-CONSTRUCTION"), []byte("FIXTURE_UNSELECTED_RULE"),
		[]byte("FIXTURE_CODEC"), m8P1U64(32))
	params := f.tuple(
		f.tuple([]byte("a_enum"), []byte{1}, []byte("FIXTURE_ONLY")),
		f.tuple([]byte("b_uint"), []byte{2}, []byte{1}),
		f.tuple([]byte("c_bool"), []byte{3}, []byte{1}),
		f.tuple([]byte("d_list"), []byte{4}, f.tuple([]byte("FIXTURE_ONLY"))),
		f.tuple([]byte("e_marker"), []byte{5}, []byte("FIXTURE")))
	_ = f.tuple([]byte("FIXTURE_UNSELECTED_RULE"), []byte{9}, []byte("FIXTURE_ONLY"),
		f.tuple([]byte("TestQualM8OrdinaryP1Construction")), params)
}

func TestQualM8OrdinaryP1Construction(t *testing.T) {
	raw, err := os.ReadFile("testdata/sp210_m8_synthetic_preparation.json")
	require.NoError(t, err)
	original := sha256.Sum256(raw)
	require.Equal(t, m8P1SourceRepinSHA256, hex.EncodeToString(original[:]))
	candidateView, err := ReadM8SyntheticPreparation(raw, m8P1SourceRepinSHA256)
	require.NoError(t, err)
	require.Equal(t, uint64(2), candidateView.ProposedSchemaCount)
	var doc m8PreparationDocument
	require.NoError(t, json.Unmarshal(raw, &doc))
	require.Empty(t, doc.Profile.CompatibilityEdges)

	f := m8P1FrameFixture{t: t, codec: &registrationRecords{
		marshaller: &marshal.GogoProtoMarshalizer{}, hasher: blake2b.NewBlake2b(),
		maxBytes: doc.Reference.RecordBound, // existing detached bound, not a release limit.
	}}
	f.publicDescriptorExamples()
	registry, catalogue := f.publicRegistry(doc.Profile)
	rootBundle := f.roots(doc, catalogue)
	// Exact candidate content identities and member lengths. This is a
	// detached representation record, not a loadable startup profile.
	type detachedMember struct {
		SHA256 string `json:"sha256"`
		Bytes  int    `json:"bytes"`
	}
	references := make(map[string]detachedMember)
	for _, member := range []struct {
		name string
		data []byte
		want detachedMember
	}{
		{"technical_root_bundle", rootBundle, detachedMember{"17b586be97181a7cc7afcd12057c5d676bad04feae4ce80fa0a8a188a741ec62", 2250}},
		{"public_schema_registry", registry, detachedMember{"ce525ebc8db967a497037fa95dd67cdeccd29e96f1fd6b2289e4b8a7c772af87", 748}},
		{"m8_normative_catalogue", catalogue, detachedMember{"f69cea599a32607f026fb09ad3b2c76bfde3304703c3e54f1de9167ab4d4ec66", 431}},
	} {
		sum := sha256.Sum256(member.data)
		got := detachedMember{hex.EncodeToString(sum[:]), len(member.data)}
		require.Equal(t, member.want, got, member.name)
		require.LessOrEqual(t, got.Bytes, doc.Reference.RecordBound)
		references[member.name] = got
		t.Logf("P1 %s bytes=%d sha256=%s", member.name, got.Bytes, got.SHA256)
	}
	// P1 profile member-reference JSON representation, not a selected
	// startup profile: no path, release digest, limits declaration or loader.
	metadata, err := json.Marshal(references)
	require.NoError(t, err)
	var observedReferences map[string]detachedMember
	require.NoError(t, json.Unmarshal(metadata, &observedReferences))
	require.Equal(t, references, observedReferences)
	// Input ordering is not canonical wire ordering. Exercise the actual
	// fixture builder with the same logical construction in reverse order.
	reordered := doc.Profile
	reordered.Schemas = slices.Clone(reordered.Schemas)
	slices.Reverse(reordered.Schemas)
	for i := range reordered.Schemas {
		reordered.Schemas[i].Fields = slices.Clone(reordered.Schemas[i].Fields)
		slices.Reverse(reordered.Schemas[i].Fields)
	}
	repeatedRegistry, repeatedCatalogue := f.publicRegistry(reordered)
	require.Equal(t, registry, repeatedRegistry)
	require.Equal(t, catalogue, repeatedCatalogue)
	require.Equal(t, rootBundle, f.roots(doc, catalogue))
	require.Equal(t, original, sha256.Sum256(raw))
	t.Logf("P1 proposal=%s source-repin-candidate=%s (detached construction only)", m8P1ProposalSHA256, m8P1SourceRepinSHA256)
}
