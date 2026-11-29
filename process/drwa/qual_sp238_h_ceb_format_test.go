package drwa

import (
	"bytes"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"os"
	"sort"
	"testing"

	"github.com/multiversx/mx-chain-core-go/hashing/blake2b"
	"github.com/multiversx/mx-chain-core-go/marshal"
	"github.com/stretchr/testify/require"
)

type sp238CEBVector struct {
	Name   string `json:"name"`
	Fields struct {
		Epoch             uint64 `json:"epoch"`
		ProgramID         string `json:"program_id_hex"`
		Token             string `json:"token_hex"`
		TokenType         uint32 `json:"token_type"`
		TransferMode      string `json:"transfer_mode_hex"`
		CapabilityMatrix  string `json:"capability_matrix_hex"`
		SupplyOrigin      string `json:"supply_origin_hex"`
		SupplyOriginShard uint32 `json:"supply_origin_shard"`
		MaxIssued         string `json:"max_cumulative_issued_hex"`
		PerNonce          string `json:"per_nonce_cap_policy_hex"`
		SupplySet         string `json:"supply_authority_set_id_hex"`
		HolderFactor      string `json:"holder_factor_profile_hex"`
		Schemas           string `json:"metadata_schema_ids_hex"`
		Eligibility       string `json:"eligibility_policy_hex"`
		FinancialCrime    string `json:"financial_crime_policy_hex"`
		TravelRule        string `json:"travel_rule_hex"`
		RoleBindings      string `json:"token_admin_role_bindings_hex"`
		AdminState        string `json:"expected_token_admin_state_hash_hex"`
		ATTable           string `json:"administrative_transfer_table_hex"`
		ClosurePlan       string `json:"closure_plan_hex"`
		WindDown          string `json:"wind_down_matrix_hex"`
		Terminal          string `json:"terminal_semantics_hash_hex"`
		GasProfile        string `json:"gas_profile_hex"`
		Commitments       string `json:"commitments_hex"`
		Authorities       []struct {
			Purpose string `json:"purpose"`
			SetID   string `json:"set_id"`
			Version uint64 `json:"version"`
			Hash    string `json:"hash_hex"`
		} `json:"authorities"`
		Manifest struct {
			Identifier string
			Version    string `json:"version_hex"`
			Hash       string `json:"hash_hex"`
		} `json:"manifest"`
		Dependencies []struct {
			Kind, Identifier string
			Version          string `json:"version_hex"`
			Hash             string `json:"hash_hex"`
		} `json:"dependencies"`
	} `json:"fields"`
	Body       string `json:"body_hex"`
	BodyHash   string `json:"body_hash_hex"`
	Bundle     string `json:"authority_bundle_hash_hex"`
	Dependency string `json:"dependency_hash_hex"`
}

func sp238Hex(t *testing.T, s string) []byte {
	t.Helper()
	raw, err := hex.DecodeString(s)
	require.NoError(t, err)
	if len(raw) == 0 {
		return nil
	}
	return raw
}

// body builds the decoded form of a vector, with both lists in the order the
// vector gives them.
func (v *sp238CEBVector) body(t *testing.T) *cebBody {
	f := v.Fields
	b := &cebBody{epoch: f.Epoch, programID: sp238Hex(t, f.ProgramID), token: sp238Hex(t, f.Token), tokenType: f.TokenType,
		transferMode: sp238Hex(t, f.TransferMode), capabilityMatrix: sp238Hex(t, f.CapabilityMatrix),
		supplyOrigin: sp238Hex(t, f.SupplyOrigin), supplyOriginShard: f.SupplyOriginShard,
		maxCumulativeIssued: sp238Hex(t, f.MaxIssued), perNonceCapPolicy: sp238Hex(t, f.PerNonce), supplyAuthoritySetID: sp238Hex(t, f.SupplySet),
		holderFactorProfile: sp238Hex(t, f.HolderFactor), metadataSchemaIDs: sp238Hex(t, f.Schemas), eligibilityPolicy: sp238Hex(t, f.Eligibility),
		financialCrimePolicy: sp238Hex(t, f.FinancialCrime), travelRule: sp238Hex(t, f.TravelRule),
		tokenAdminRoleBindings: sp238Hex(t, f.RoleBindings), expectedTokenAdminStateHash: sp238Hex(t, f.AdminState),
		administrativeTransferTable: sp238Hex(t, f.ATTable), closurePlan: sp238Hex(t, f.ClosurePlan), windDownMatrix: sp238Hex(t, f.WindDown),
		terminalSemanticsHash: sp238Hex(t, f.Terminal), gasProfile: sp238Hex(t, f.GasProfile), commitments: sp238Hex(t, f.Commitments)}
	b.terminalBurnWithoutOriginSignature = string(b.closurePlan) == "burn-and-retire"
	b.manifest = LocalDependencyReference{[]byte(cebManifestKind), []byte(f.Manifest.Identifier), sp238Hex(t, f.Manifest.Version), sp238Hex(t, f.Manifest.Hash)}
	for _, a := range f.Authorities {
		b.authorities = append(b.authorities, cebAuthority{[]byte(a.Purpose), []byte(a.SetID), a.Version, sp238Hex(t, a.Hash)})
	}
	for _, d := range f.Dependencies {
		b.dependencies = append(b.dependencies, LocalDependencyReference{[]byte(d.Kind), []byte(d.Identifier), sp238Hex(t, d.Version), sp238Hex(t, d.Hash)})
	}
	return b
}

func sp238SortCEB(b *cebBody) {
	sort.Slice(b.authorities, func(i, j int) bool {
		x, y := b.authorities[i], b.authorities[j]
		return bytes.Compare(qualRecordFrame(x.purpose, x.setID, binary.BigEndian.AppendUint64(nil, x.version)),
			qualRecordFrame(y.purpose, y.setID, binary.BigEndian.AppendUint64(nil, y.version))) < 0
	})
	sort.Slice(b.dependencies, func(i, j int) bool {
		x, y := b.dependencies[i], b.dependencies[j]
		return bytes.Compare(qualRecordFrame(x.Kind, x.ID, x.Version), qualRecordFrame(y.Kind, y.ID, y.Version)) < 0
	})
}

func sp238CEBVectors(t *testing.T) []sp238CEBVector {
	t.Helper()
	raw, err := os.ReadFile("testdata/sp2_38_ceb_vectors.json")
	require.NoError(t, err)
	var file struct {
		Format  string           `json:"format"`
		Vectors []sp238CEBVector `json:"vectors"`
	}
	require.NoError(t, json.Unmarshal(raw, &file))
	require.Equal(t, CEBFormatTag, file.Format)
	require.Len(t, file.Vectors, 4)
	return file.Vectors
}

func sp238CEBCodec(t *testing.T) *registrationRecords {
	t.Helper()
	codec, err := newRegistrationRecords(qualRegistrationStore(t, 0), &marshal.GogoProtoMarshalizer{}, blake2b.NewBlake2b(), 4096)
	require.NoError(t, err)
	return codec
}

// The CEB body format has one encoding. The vectors were computed outside the
// product (a script kept with the row's evidence). For each: the product
// writes exactly the vector's bytes, reads them back to the same fields,
// derives the vector's authority bundle hash and dependency hash, and refuses
// to write lists that are out of order.
func TestQualSP238CEBFormatVectors(t *testing.T) {
	codec := sp238CEBCodec(t)
	for _, v := range sp238CEBVectors(t) {
		want := sp238Hex(t, v.Body)
		given := v.body(t)
		ordered := v.body(t)
		sp238SortCEB(ordered)
		raw, err := encodeCEB(codec, ordered)
		require.NoError(t, err, v.Name)
		require.Equal(t, hex.EncodeToString(want), hex.EncodeToString(raw), v.Name)
		require.Equal(t, v.BodyHash, hex.EncodeToString(codec.hasher.Compute(string(raw))), v.Name)
		if len(given.authorities) > 1 && !bytes.Equal(given.authorities[0].purpose, ordered.authorities[0].purpose) ||
			len(given.authorities) > 1 && given.authorities[0].version != ordered.authorities[0].version {
			_, err = encodeCEB(codec, given)
			require.ErrorIs(t, err, errCEBBody, v.Name+": authority sets out of order")
		}

		decoded, err := decodeCEB(codec, want)
		require.NoError(t, err, v.Name)
		require.Equal(t, v.Bundle, hex.EncodeToString(decoded.authorityBundleHash), v.Name)
		again, err := encodeCEB(codec, decoded)
		require.NoError(t, err, v.Name)
		require.Equal(t, want, again, v.Name+": what was read writes the same bytes")
		require.Equal(t, ordered.epoch, decoded.epoch, v.Name)
		require.Equal(t, ordered.tokenType, decoded.tokenType, v.Name)
		require.Equal(t, ordered.supplyOriginShard, decoded.supplyOriginShard, v.Name)
		require.Equal(t, ordered.terminalBurnWithoutOriginSignature, decoded.terminalBurnWithoutOriginSignature, v.Name)
		for label, pair := range map[string][2][]byte{
			"programme": {ordered.programID, decoded.programID}, "token": {ordered.token, decoded.token},
			"supply origin": {ordered.supplyOrigin, decoded.supplyOrigin}, "closure plan": {ordered.closurePlan, decoded.closurePlan},
			"gas profile": {ordered.gasProfile, decoded.gasProfile}, "commitments": {ordered.commitments, decoded.commitments},
			"transfer mode": {ordered.transferMode, decoded.transferMode}, "wind-down matrix": {ordered.windDownMatrix, decoded.windDownMatrix},
		} {
			require.True(t, bytes.Equal(pair[0], pair[1]), "%s: %s", v.Name, label)
		}
		require.Len(t, decoded.authorities, len(ordered.authorities), v.Name)
		for i, a := range ordered.authorities {
			require.Equal(t, a.reference(), decoded.authorities[i].reference(), v.Name)
		}
		require.Len(t, decoded.dependencies, len(ordered.dependencies), v.Name)
		commitment, err := LocalDependencyCommitment(codec.hasher, decoded.references())
		require.NoError(t, err)
		require.Equal(t, v.Dependency, hex.EncodeToString(commitment), v.Name+": the dependency hash of an acknowledgement")
		require.Len(t, decoded.references(), len(decoded.authorities)+1+len(decoded.dependencies))
		require.Equal(t, ordered.manifest, decoded.manifest, v.Name)
	}
}

// Every body that is not exactly a body of the format is refused: each of the
// 27 fields removed, the fields the format fixes with another value, widths,
// the terminal-burn flag against the closure plan, the bundle hash, the order
// and repetition of both lists, and bytes around a valid body.
func TestQualSP238CEBFormatRefusals(t *testing.T) {
	codec := sp238CEBCodec(t)
	v := sp238CEBVectors(t)[0]
	good := sp238Hex(t, v.Body)
	_, err := decodeCEB(codec, good)
	require.NoError(t, err)
	fields := func() [][]byte { return qualA38Split(bytes.Clone(good)) }
	require.Len(t, fields(), 27)
	refused := func(label string, raw []byte) {
		t.Helper()
		body, e := decodeCEB(codec, raw)
		require.ErrorIs(t, e, errCEBBody, label)
		require.Nil(t, body, label)
	}
	refused("no body", nil)
	refused("a body over the record bound", make([]byte, 4097))
	refused("bytes that are no frame", []byte{0xff, 0xff, 0xff})
	refused("26 fields", qualRecordFrame(fields()[:26]...))
	refused("28 fields", qualRecordFrame(append(fields(), []byte{1})...))
	refused("trailing bytes", append(bytes.Clone(good), 0x10, 0))
	for i := 0; i < 27; i++ {
		f := fields()
		if len(f[i]) == 0 {
			continue
		}
		if i == 6 || i == 7 || (i >= 9 && i <= 13) || i == 16 || i == 19 || i == 21 || i == 23 || i == 25 || i == 26 {
			// A carried section may be empty; emptied, the body is another
			// valid body with another hash.
			f[i] = nil
			changed, e := decodeCEB(codec, qualRecordFrame(f...))
			require.NoError(t, e, "carried section %d emptied", i)
			require.NotNil(t, changed)
			continue
		}
		f[i] = nil
		refused("field emptied", qualRecordFrame(f...))
	}
	with := func(index int, value []byte) []byte {
		f := fields()
		f[index] = value
		return qualRecordFrame(f...)
	}
	supply := func(index int, value []byte) []byte {
		s := qualA38Split(fields()[8])
		s[index] = value
		return with(8, qualRecordFrame(s...))
	}
	hash := sp226Hash([]byte("another"))
	for label, raw := range map[string][]byte{
		"another format tag":                    with(0, []byte("DRWA/CEB/experimental2")),
		"epoch zero":                            with(1, make([]byte, 8)),
		"a seven-byte epoch":                    with(1, make([]byte, 7)),
		"a token with a nonce":                  with(3, append([]byte("TOKEN-abcdef"), 0, 1)),
		"a three-byte token type":               with(4, []byte{0, 0, 1}),
		"another policy scope":                  with(5, []byte("PER_NONCE")),
		"another supply path":                   supply(0, []byte("ANOTHER_PATH")),
		"a supply origin of 31 bytes":           supply(1, bytes.Repeat([]byte{7}, 31)),
		"a three-byte origin shard":             supply(2, []byte{0, 0, 1}),
		"another burn policy":                   supply(5, []byte("ANYONE")),
		"a terminal flag of two":                supply(6, []byte{2}),
		"a terminal flag of two bytes":          supply(6, []byte{1, 1}),
		"terminal burn off for burn-and-retire": supply(6, []byte{0}),
		"no supply authority set":               supply(7, nil),
		"a supply policy of seven fields":       with(8, qualRecordFrame(qualA38Split(fields()[8])[:7]...)),
		"another bundle hash":                   with(15, hash),
		"a bundle hash of 31 bytes":             with(15, hash[:31]),
		"another manager profile":               with(17, []byte("ANY")),
		"an admin state hash of 31 bytes":       with(18, hash[:31]),
		"another closure plan":                  with(20, []byte("burn")),
		"preserve-and-close with terminal burn": with(20, []byte("preserve-and-close")),
		"a terminal semantics hash of 31 bytes": with(22, hash[:31]),
		"authority sets that are no list":       with(14, []byte{0xff, 0xff}),
		"dependencies that are no list":         with(25, []byte{0xff, 0xff}),
		"a manifest of two fields":              with(24, qualRecordFrame([]byte("drwa-manifest"), []byte{3})),
		"a manifest without an identifier":      with(24, qualRecordFrame(nil, []byte{3}, hash)),
		"a manifest without a version":          with(24, qualRecordFrame([]byte("drwa-manifest"), nil, hash)),
		"a manifest hash of 31 bytes":           with(24, qualRecordFrame([]byte("drwa-manifest"), []byte{3}, hash[:31])),
	} {
		refused(label, raw)
	}

	// Lists: order, repeats, widths, and an authority among the dependencies.
	authorities, dependencies := qualA38Split(fields()[14]), qualA38Split(fields()[25])
	require.Len(t, authorities, 2)
	require.Len(t, dependencies, 2)
	first := qualA38Split(authorities[0])
	dependency := qualA38Split(dependencies[0])
	for label, raw := range map[string][]byte{
		"authority sets in the other order":        with(14, qualRecordFrame(authorities[1], authorities[0])),
		"one authority set twice":                  with(14, qualRecordFrame(authorities[0], authorities[0])),
		"an authority set of three fields":         with(14, qualRecordFrame(qualRecordFrame(first[:3]...), authorities[1])),
		"an authority set without a purpose":       with(14, qualRecordFrame(qualRecordFrame(nil, first[1], first[2], first[3]), authorities[1])),
		"an authority set without an id":           with(14, qualRecordFrame(qualRecordFrame(first[0], nil, first[2], first[3]), authorities[1])),
		"a seven-byte set version":                 with(14, qualRecordFrame(qualRecordFrame(first[0], first[1], first[2][:7], first[3]), authorities[1])),
		"a set hash of 31 bytes":                   with(14, qualRecordFrame(qualRecordFrame(first[0], first[1], first[2], first[3][:31]), authorities[1])),
		"one authority set fewer":                  with(14, qualRecordFrame(authorities[0])),
		"dependencies in the other order":          with(25, qualRecordFrame(dependencies[1], dependencies[0])),
		"one dependency twice":                     with(25, qualRecordFrame(dependencies[0], dependencies[0])),
		"a dependency of three fields":             with(25, qualRecordFrame(qualRecordFrame(dependency[:3]...), dependencies[1])),
		"an authority among the dependencies":      with(25, qualRecordFrame(qualRecordFrame([]byte("authority:X"), dependency[1], dependency[2], dependency[3]), dependencies[0], dependencies[1])),
		"a second manifest among the dependencies": with(25, qualRecordFrame(dependencies[0], qualRecordFrame([]byte("manifest-profile"), dependency[1], dependency[2], dependency[3]), dependencies[1])),
	} {
		refused(label, raw)
	}
	// A body with one authority set fewer and its own bundle hash is another
	// valid body: the bundle hash is what binds the list.
	one := sp238CEBVectors(t)[0].body(t)
	sp238SortCEB(one)
	one.authorities = one.authorities[:1]
	fewer, err := encodeCEB(codec, one)
	require.NoError(t, err)
	decoded, err := decodeCEB(codec, fewer)
	require.NoError(t, err)
	require.NotEqual(t, sp238Hex(t, v.Bundle), decoded.authorityBundleHash)

	// Writing: nothing, no authority set, a dependency without a hash.
	_, err = encodeCEB(nil, one)
	require.ErrorIs(t, err, errCEBBody)
	_, err = encodeCEB(codec, nil)
	require.ErrorIs(t, err, errCEBBody)
	none := *one
	none.authorities = nil
	_, err = encodeCEB(codec, &none)
	require.ErrorIs(t, err, errCEBBody)
	short := *one
	short.authorities = []cebAuthority{{one.authorities[0].purpose, one.authorities[0].setID, 1, hash[:31]}}
	_, err = encodeCEB(codec, &short)
	require.ErrorIs(t, err, errCEBBody)
	unkind := *one
	unkind.manifest.Kind = []byte("schema")
	_, err = encodeCEB(codec, &unkind)
	require.ErrorIs(t, err, errCEBBody, "a manifest of another kind")
	unordered := *one
	unordered.dependencies = []LocalDependencyReference{one.dependencies[1], one.dependencies[0]}
	_, err = encodeCEB(codec, &unordered)
	require.ErrorIs(t, err, errCEBBody)
	_, err = decodeCEB(nil, good)
	require.ErrorIs(t, err, errCEBBody)
}

// A body larger than the record bound cannot be written, at whichever level
// the bound is passed: one authority set, the list of them, one dependency,
// the list of them, the supply policy, the whole body. Bound here: 4,096.
func TestQualSP238CEBFormatIsBoundedByTheRecordBound(t *testing.T) {
	codec := sp238CEBCodec(t)
	base := func() *cebBody {
		b := sp238CEBVectors(t)[0].body(t)
		sp238SortCEB(b)
		return b
	}
	_, err := encodeCEB(codec, base())
	require.NoError(t, err)
	hash := sp226Hash([]byte("material"))
	wide := func(n int) []byte { return bytes.Repeat([]byte{'x'}, n) }
	for label, change := range map[string]func(*cebBody){
		"an authority set whose identity fits and whose frame does not": func(b *cebBody) {
			b.authorities = []cebAuthority{{wide(4060), []byte("set"), 1, hash}}
		},
		"an authority identity over the bound": func(b *cebBody) {
			b.authorities = []cebAuthority{{wide(4100), []byte("set"), 1, hash}}
		},
		"authority sets that fit one by one and not together": func(b *cebBody) {
			b.authorities = []cebAuthority{{append([]byte("a"), wide(1990)...), []byte("set"), 1, hash}, {append([]byte("b"), wide(1990)...), []byte("set"), 1, hash}}
		},
		"a dependency whose identity fits and whose frame does not": func(b *cebBody) {
			b.dependencies = []LocalDependencyReference{{wide(4050), []byte("id"), []byte{1}, hash}}
		},
		"a dependency identity over the bound": func(b *cebBody) {
			b.dependencies = []LocalDependencyReference{{wide(4100), []byte("id"), []byte{1}, hash}}
		},
		"dependencies that fit one by one and not together": func(b *cebBody) {
			b.dependencies = []LocalDependencyReference{{append([]byte("a"), wide(1990)...), []byte("id"), []byte{1}, hash},
				{append([]byte("b"), wide(1990)...), []byte("id"), []byte{1}, hash}}
		},
		"a supply policy over the bound": func(b *cebBody) { b.maxCumulativeIssued = wide(4100) },
		"sections that fit one by one and not together": func(b *cebBody) {
			b.transferMode, b.capabilityMatrix, b.windDownMatrix, b.commitments = wide(1200), wide(1200), wide(1200), wide(1200)
		},
	} {
		b := base()
		change(b)
		raw, encodeErr := encodeCEB(codec, b)
		require.ErrorIs(t, encodeErr, errCEBBody, label)
		require.Nil(t, raw, label)
	}
}
