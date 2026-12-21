package drwa

import (
	"bytes"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"os"
	"testing"

	"github.com/multiversx/mx-chain-core-go/core"
	"github.com/multiversx/mx-chain-core-go/data/batch"
	"github.com/multiversx/mx-chain-core-go/hashing/blake2b"
	"github.com/multiversx/mx-chain-core-go/marshal"
	"github.com/stretchr/testify/require"
)

// Only the outer nine-field D2 Batch is changed. Every nested native frame
// remains exact. SYNTHETIC — localnet/in-process only (entry 296).
type x57D2OuterWire struct {
	marshal.GogoProtoMarshalizer
	alter func([]byte) []byte
}

func (m *x57D2OuterWire) Marshal(value interface{}) ([]byte, error) {
	raw, err := m.GogoProtoMarshalizer.Marshal(value)
	if err == nil {
		if b, ok := value.(*batch.Batch); ok && len(b.Data) == 9 &&
			bytes.Equal(b.Data[0], []byte("DRWA/TERMINAL_SEMANTICS/localnet-v2")) {
			return m.alter(raw), nil
		}
	}
	return raw, err
}

func (m *x57D2OuterWire) IsInterfaceNil() bool { return m == nil }

func x57D2FirstWireField(t *testing.T, raw []byte) int {
	t.Helper()
	require.Equal(t, byte(0x0a), raw[0])
	n, width := binary.Uvarint(raw[1:])
	require.Positive(t, width)
	return 1 + width + int(n)
}

func TestX57D2RefusesNoncanonicalOuterWire(t *testing.T) {
	for _, tc := range []struct {
		name  string
		alter func(*testing.T, []byte) []byte
	}{
		{"unknown-field", func(_ *testing.T, raw []byte) []byte {
			return append(bytes.Clone(raw), 0x10, 0x00)
		}},
		{"reordered-fields", func(t *testing.T, raw []byte) []byte {
			first := x57D2FirstWireField(t, raw)
			second := first + x57D2FirstWireField(t, raw[first:])
			return append(append(bytes.Clone(raw[first:second]), raw[:first]...), raw[second:]...)
		}},
		{"nonminimal-varint", func(t *testing.T, raw []byte) []byte {
			require.Less(t, raw[1], byte(0x80))
			return append([]byte{raw[0], raw[1] | 0x80, 0x00}, raw[2:]...)
		}},
		{"duplicate-field", func(t *testing.T, raw []byte) []byte {
			return append(bytes.Clone(raw), raw[:x57D2FirstWireField(t, raw)]...)
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			codec, body, profile, active, canonical, _ := x57D2Fixture(t)
			mutated := tc.alter(t, canonical)
			require.NotEqual(t, canonical, mutated)
			codec.marshaller = &x57D2OuterWire{alter: func(_ []byte) []byte { return bytes.Clone(mutated) }}
			_, _, err := deriveTerminalSemantics(codec, active, profile, body)
			require.ErrorIs(t, err, errTerminalD2)
			body.terminalSemanticsHash = blake2b.NewBlake2b().Compute(string(mutated))
			require.ErrorIs(t, verifyTerminalSemantics(codec, active, profile, body), errTerminalD2)
		})
	}
}

// SYNTHETIC — localnet/in-process only; does not satisfy any authentic-source
// requirement (entry 296). X56 ADMITted the physical choice; the later
// machine-readable CEB projection is separately identified in the evidence.
type x57VectorFile struct {
	Vectors []struct {
		Name                 string `json:"name"`
		PreimageHex          string `json:"preimage_hex"`
		DerivedBlake2b256Hex string `json:"derived_blake2b256_hex"`
	} `json:"vectors"`
}

type x57LeavesFile struct {
	Manifest struct {
		IDHex       string `json:"id_hex"`
		VersionHex  string `json:"version_hex"`
		HashHex     string `json:"hash_hex"`
		MaterialHex string `json:"material_hex"`
	} `json:"manifest"`
}

type x57ProfileFile struct {
	ProfileID  string `json:"profile_id"`
	VersionHex string `json:"version_hex"`
}

type x57Active struct{ digest [32]byte }

func (a *x57Active) ReadVerifiedActiveProfileDigest() ([32]byte, error) { return a.digest, nil }
func (a *x57Active) IsInterfaceNil() bool                               { return a == nil }

type x57ChangingActive struct {
	first, second [32]byte
	reads         int
}

func (a *x57ChangingActive) ReadVerifiedActiveProfileDigest() ([32]byte, error) {
	a.reads++
	if a.reads == 1 {
		return a.first, nil
	}
	return a.second, nil
}
func (a *x57ChangingActive) IsInterfaceNil() bool { return a == nil }

func x57Hex(t *testing.T, value string) []byte {
	t.Helper()
	out, err := hex.DecodeString(value)
	require.NoError(t, err)
	return out
}

func x57D2Fixture(t *testing.T) (*registrationRecords, *cebBody, *terminalD2Profile, *x57Active, []byte, []byte) {
	t.Helper()
	var vectors x57VectorFile
	data, err := os.ReadFile("testdata/x57_terminal_vectors.json")
	require.NoError(t, err)
	require.NoError(t, json.Unmarshal(data, &vectors))
	var leaves x57LeavesFile
	data, err = os.ReadFile("testdata/x57_c01_proposed_leaves.json")
	require.NoError(t, err)
	require.NoError(t, json.Unmarshal(data, &leaves))
	var profile x57ProfileFile
	data, err = os.ReadFile("testdata/x57_terminal_profile_spec.json")
	require.NoError(t, err)
	require.NoError(t, json.Unmarshal(data, &profile))
	profileMaterial := data
	var profileSHA [32]byte
	copy(profileSHA[:], x57Hex(t, "345bb46b1f3e3c48b1baf2808edc82c78982d1d16dca361903fc0f7fcc299323"))
	codec := &registrationRecords{marshaller: &marshal.GogoProtoMarshalizer{}, hasher: blake2b.NewBlake2b(), maxBytes: 4096}
	preimage := x57Hex(t, vectors.Vectors[0].PreimageHex)
	fields, err := codec.unframe(preimage, 9)
	require.NoError(t, err)
	var digest [32]byte
	copy(digest[:], blake2b.NewBlake2b().Compute("x57 synthetic active profile"))
	active := &x57Active{digest: digest}
	ref := LocalDependencyReference{Kind: []byte(cebManifestKind), ID: x57Hex(t, leaves.Manifest.IDHex),
		Version: x57Hex(t, leaves.Manifest.VersionHex), Hash: x57Hex(t, leaves.Manifest.HashHex)}
	material := x57Hex(t, leaves.Manifest.MaterialHex)
	origin, err := codec.unframe(fields[4], 2)
	require.NoError(t, err)
	trackingAndPolicy, err := codec.unframeBatch(true, fields[6], 2)
	require.NoError(t, err)
	require.Equal(t, []byte{1}, trackingAndPolicy[0])
	holder, err := codec.unframe(fields[8], 9)
	require.NoError(t, err)
	restrictions, err := codec.unframe(holder[8], 6)
	require.NoError(t, err)
	factors, err := codec.frame(holder[:7]...)
	require.NoError(t, err)
	crime, err := codec.frame(restrictions[:3]...)
	require.NoError(t, err)
	travel, err := codec.frame(restrictions[3:5]...)
	require.NoError(t, err)
	body := &cebBody{epoch: 1, programID: []byte("synthetic-sp2-03-programme-2"), token: []byte("TOKEN-abcdef"),
		tokenType: uint32(core.Fungible), supplyOrigin: origin[0], supplyOriginShard: binary.BigEndian.Uint32(origin[1]),
		closurePlan: fields[2], windDownMatrix: fields[3], capabilityMatrix: trackingAndPolicy[1],
		administrativeTransferTable: fields[7], holderFactorProfile: factors, eligibilityPolicy: holder[7],
		financialCrimePolicy: crime, travelRule: travel, commitments: restrictions[5], manifest: ref,
		transferMode: []byte(c01TransferMode)}
	specInput := terminalD2Profile{ID: []byte(profile.ProfileID), Version: x57Hex(t, profile.VersionHex),
		ActiveDigest: digest, Manifest: ref, Material: material,
		Selection: profileMaterial, SelectionSHA: profileSHA,
		// X56-ADMITted synthetic owning-profile swap point. This fixture does
		// not claim a current production interpretation or authentic meaning.
		Interpret: interpretSyntheticC01Terminal,
	}
	spec, err := newTerminalD2Profile(specInput)
	require.NoError(t, err)
	return codec, body, spec, active, preimage, x57Hex(t, vectors.Vectors[0].DerivedBlake2b256Hex)
}

func TestX57D2NativeProducerMatchesIndependentVector(t *testing.T) {
	codec, body, spec, active, expectedPreimage, expectedHash := x57D2Fixture(t)
	preimage, digest, err := deriveTerminalSemantics(codec, active, spec, body)
	require.NoError(t, err)
	require.Equal(t, expectedPreimage, preimage)
	require.Equal(t, expectedHash, digest)
	body.terminalSemanticsHash = bytes.Clone(digest)
	require.NoError(t, verifyTerminalSemantics(codec, active, spec, body))
}

func TestX57D2ConsumesOwner216SelectedPolicyBytes(t *testing.T) {
	codec, body, profile, active, _, _ := x57D2Fixture(t)
	selected, err := encodeC01PolicyFields(codec)
	require.NoError(t, err)
	require.Equal(t, selected.transferMode, body.transferMode)
	require.Equal(t, selected.capabilityMatrix, body.capabilityMatrix)
	require.Equal(t, selected.eligibilityPolicy, body.eligibilityPolicy)
	_, _, err = deriveTerminalSemantics(codec, active, profile, body)
	require.NoError(t, err)
}

func TestX57D2RefusesPreOwner216PolicyWire(t *testing.T) {
	for _, name := range []string{"one-byte-capability", "untagged-holder", "reordered-value-rows"} {
		t.Run(name, func(t *testing.T) {
			codec, body, profile, active, _, _ := x57D2Fixture(t)
			switch name {
			case "one-byte-capability":
				body.capabilityMatrix = []byte{1}
			case "untagged-holder":
				fields, err := codec.unframeBatch(true, body.eligibilityPolicy, 7)
				require.NoError(t, err)
				body.eligibilityPolicy, err = codec.frameBatch(true, fields[1:]...)
				require.NoError(t, err)
			case "reordered-value-rows":
				fields, err := codec.unframeBatch(true, body.capabilityMatrix, 3)
				require.NoError(t, err)
				body.capabilityMatrix, err = codec.frameBatch(true, fields[0], fields[2], fields[1])
				require.NoError(t, err)
			}
			_, err := interpretSyntheticC01Terminal(codec, body)
			require.ErrorIs(t, err, errTerminalD2, "Owner216 policy bytes must refuse at the interpreter")
			_, _, err = deriveTerminalSemantics(codec, active, profile, body)
			require.ErrorIs(t, err, errTerminalD2)
		})
	}
}

func TestX57D2RefusesOwner216TrackingFrameOverRecordBound(t *testing.T) {
	codec, body, _, _, _, _ := x57D2Fixture(t)
	codec.maxBytes = len(body.capabilityMatrix)
	_, err := decodeC01PolicyData(codec, body)
	require.NoError(t, err, "the exact Owner216 matrix must fit the selected record bound")
	_, err = interpretSyntheticC01Terminal(codec, body)
	require.ErrorIs(t, err, errTerminalD2, "the required tracking wrapper must not exceed that bound")
}

func TestX57D2RefusesChangedProfileAndFields(t *testing.T) {
	codec, body, spec, active, _, digest := x57D2Fixture(t)
	body.terminalSemanticsHash = digest
	var vectors x57VectorFile
	data, err := os.ReadFile("testdata/x57_terminal_vectors.json")
	require.NoError(t, err)
	require.NoError(t, json.Unmarshal(data, &vectors))
	var restrictionVariant []byte
	for _, vector := range vectors.Vectors {
		if vector.Name == "restriction-lifetime-changed" {
			parts, e := codec.unframe(x57Hex(t, vector.PreimageHex), 9)
			require.NoError(t, e)
			restrictionVariant = parts[8]
		}
	}
	require.NotEmpty(t, restrictionVariant)
	for name, change := range map[string]func(){
		"profile":            func() { active.digest[0] ^= 1 },
		"manifest":           func() { body.manifest.Version[0] ^= 1 },
		"token-type":         func() { body.tokenType = uint32(core.SemiFungible) },
		"closure":            func() { body.closurePlan[0] ^= 1 },
		"wind-down":          func() { body.windDownMatrix[0] ^= 1 },
		"origin":             func() { body.supplyOrigin[0] ^= 1 },
		"burn":               func() { body.terminalBurnWithoutOriginSignature = true },
		"tracking":           func() { body.capabilityMatrix[0] ^= 1 },
		"admin":              func() { body.administrativeTransferTable[0] ^= 1 },
		"holder-meaning":     func() { body.holderFactorProfile[0] ^= 1 },
		"holder-policy":      func() { body.eligibilityPolicy[0] ^= 1 },
		"crime-restriction":  func() { body.financialCrimePolicy[0] ^= 1 },
		"travel-restriction": func() { body.travelRule[0] ^= 1 },
		"d4-scope":           func() { body.commitments[0] ^= 1 },
		"restriction-meaning": func() {
			parts, e := codec.unframe(restrictionVariant, 9)
			require.NoError(t, e)
			restrictions, e := codec.unframe(parts[8], 6)
			require.NoError(t, e)
			body.financialCrimePolicy, e = codec.frame(restrictions[:3]...)
			require.NoError(t, e)
		},
	} {
		t.Run(name, func(t *testing.T) {
			c, b, s, a, _, d := x57D2Fixture(t)
			b.terminalSemanticsHash = d
			codec, body, spec, active = c, b, s, a
			change()
			require.ErrorIs(t, verifyTerminalSemantics(codec, active, spec, body), errTerminalD2)
		})
	}
}

func TestX57D2NativeCurrentCEBReadback(t *testing.T) {
	codec, source, spec, active, _, expected := x57D2Fixture(t)
	makeCEB := func(mutate func(*cebBody)) *sp238CEB {
		fixture := sp238NewCEB(t, "TOKEN-abcdef", 1, syntheticPreserveAndClose, func(b *cebBody) {
			b.programID, b.tokenType = bytes.Clone(source.programID), source.tokenType
			b.transferMode = bytes.Clone(source.transferMode)
			b.supplyOrigin, b.supplyOriginShard = bytes.Clone(source.supplyOrigin), source.supplyOriginShard
			b.windDownMatrix = bytes.Clone(source.windDownMatrix)
			b.capabilityMatrix = bytes.Clone(source.capabilityMatrix)
			b.administrativeTransferTable = bytes.Clone(source.administrativeTransferTable)
			b.holderFactorProfile = bytes.Clone(source.holderFactorProfile)
			b.eligibilityPolicy = bytes.Clone(source.eligibilityPolicy)
			b.financialCrimePolicy = bytes.Clone(source.financialCrimePolicy)
			b.travelRule = bytes.Clone(source.travelRule)
			b.commitments = bytes.Clone(source.commitments)
			b.manifest = spec.Manifest
			b.terminalSemanticsHash = bytes.Clone(expected)
			if mutate != nil {
				mutate(b)
			}
		})
		for i, ref := range fixture.references {
			if string(ref.Kind) == cebManifestKind {
				fixture.materials[i] = bytes.Clone(spec.Material)
			}
		}
		return fixture
	}
	baseline := makeCEB(nil)
	_, derived, err := deriveTerminalSemantics(codec, active, spec, baseline.body)
	require.NoError(t, err)
	require.Equal(t, expected, derived)
	store := qualRegistrationStore(t, 0)
	gate := sp238Gate(t, store)
	baseline.install(t, gate, -1)
	before := store.JournalLen()
	require.NoError(t, verifyCurrentTerminalSemantics(gate, active, spec, baseline.body.token, 1))
	require.Equal(t, before, store.JournalLen(), "readback must not mutate state")
	// Round 57: every read of this node's state keeps its class.
	qualR57EveryPositionNodeLocal(t, store, func() error {
		return verifyCurrentTerminalSemantics(gate, active, spec, baseline.body.token, 1)
	}, "terminal D2 current semantics")
	requireR57Deterministic(t, verifyCurrentTerminalSemantics(gate, active, spec, baseline.body.token, 2), errTerminalD2)
	gate.codec.marshaller = &x57D2OuterWire{alter: func(raw []byte) []byte {
		return append(raw, 0x10, 0x00)
	}}
	require.ErrorIs(t, verifyCurrentTerminalSemantics(gate, active, spec, baseline.body.token, 1), errTerminalD2)
	require.Equal(t, before, store.JournalLen(), "noncanonical readback must not mutate state")
	gate.codec.marshaller = &marshal.GogoProtoMarshalizer{}

	var vectors x57VectorFile
	vectorData, err := os.ReadFile("testdata/x57_terminal_vectors.json")
	require.NoError(t, err)
	require.NoError(t, json.Unmarshal(vectorData, &vectors))
	var hostileDigest []byte
	for _, vector := range vectors.Vectors {
		if vector.Name == "wrong-origin" {
			hostileDigest = x57Hex(t, vector.DerivedBlake2b256Hex)
		}
	}
	require.Len(t, hostileDigest, 32)
	wrong := makeCEB(func(b *cebBody) { b.supplyOrigin[0] ^= 1; b.terminalSemanticsHash = hostileDigest })
	badStore := qualRegistrationStore(t, 0)
	badGate := sp238Gate(t, badStore)
	wrong.install(t, badGate, -1)
	badBefore := badStore.JournalLen()
	require.ErrorIs(t, verifyCurrentTerminalSemantics(badGate, active, spec, wrong.body.token, 1), errTerminalD2)
	require.Equal(t, badBefore, badStore.JournalLen())
	require.ErrorIs(t, verifyCurrentTerminalSemantics(nil, active, spec, baseline.body.token, 1), errTerminalD2)
	require.ErrorIs(t, verifyCurrentTerminalSemantics(gate, active, spec, baseline.body.token, 2), errTerminalD2)
	other := *spec
	other.Material = []byte("wrong material")
	require.ErrorIs(t, verifyCurrentTerminalSemantics(gate, active, &other, baseline.body.token, 1), errTerminalD2)
	changed := &x57ChangingActive{first: active.digest, second: active.digest}
	changed.second[0] ^= 1
	require.ErrorIs(t, verifyCurrentTerminalSemantics(gate, changed, spec, baseline.body.token, 1), errTerminalD2)
	// A hostile owning interpreter that changes the native current pointer
	// during readback cannot leave the earlier view usable.
	mutStore := qualRegistrationStore(t, 0)
	mutGate := sp238Gate(t, mutStore)
	baseline.install(t, mutGate, -1)
	next := sp238NewCEB(t, "TOKEN-abcdef", 2, syntheticPreserveAndClose, nil)
	_, err = mutGate.installBody(next.body.token, 2, next.raw)
	require.NoError(t, err)
	mutating := *spec
	original := spec.Interpret
	mutating.Interpret = func(c *registrationRecords, b *cebBody) ([8][]byte, error) {
		groups, e := original(c, b)
		if e != nil {
			return groups, e
		}
		if e = mutGate.installCurrent(b.token, 2, next.hash); e != nil {
			return groups, e
		}
		return groups, nil
	}
	require.ErrorIs(t, verifyCurrentTerminalSemantics(mutGate, active, &mutating, baseline.body.token, 1), errTerminalD2)
}

func TestX57D2ProfileSelectionAndNativeGuards(t *testing.T) {
	codec, body, spec, active, _, _ := x57D2Fixture(t)
	_, err := interpretSyntheticC01Terminal(nil, body)
	require.ErrorIs(t, err, errTerminalD2, "no native codec")
	burnBody := *body
	burnBody.terminalBurnWithoutOriginSignature = true
	burnGroups, err := interpretSyntheticC01Terminal(codec, &burnBody)
	require.NoError(t, err)
	require.Equal(t, []byte{1}, burnGroups[4], "explicit burn byte")
	bad := *spec
	bad.Selection = bytes.Clone(spec.Selection)
	bad.Selection[0] ^= 1
	_, err = newTerminalD2Profile(bad)
	require.ErrorIs(t, err, errTerminalD2, "changed reviewed material")
	bad = *spec
	bad.Version = []byte{3}
	_, err = newTerminalD2Profile(bad)
	require.ErrorIs(t, err, errTerminalD2, "different profile version")
	var selection map[string]any
	require.NoError(t, json.Unmarshal(spec.Selection, &selection))
	groups := selection["canonical_groups_hex"].([]any)
	groups[7] = "zz"
	invalid, err := json.Marshal(selection)
	require.NoError(t, err)
	bad = *spec
	bad.Selection, bad.SelectionSHA = invalid, sha256.Sum256(invalid)
	_, err = newTerminalD2Profile(bad)
	require.ErrorIs(t, err, errTerminalD2, "invalid physical group")

	short := *codec
	bounded := *spec
	var saved [8][]byte
	for i := range saved {
		saved[i] = bytes.Clone(spec.Expected[i])
	}
	bounded.Interpret = func(*registrationRecords, *cebBody) ([8][]byte, error) { return saved, nil }
	short.maxBytes = 10
	_, _, err = deriveTerminalSemantics(&short, active, &bounded, body)
	require.ErrorIs(t, err, errTerminalD2, "type frame bound")
	short.maxBytes = 35
	_, _, err = deriveTerminalSemantics(&short, active, &bounded, body)
	require.ErrorIs(t, err, errTerminalD2, "origin frame bound")
	short.maxBytes = 100
	_, _, err = deriveTerminalSemantics(&short, active, &bounded, body)
	require.ErrorIs(t, err, errTerminalD2, "whole preimage bound")

	bad = *spec
	bad.Interpret = func(*registrationRecords, *cebBody) ([8][]byte, error) { return saved, nil }
	body.supplyOrigin[0] ^= 1
	_, _, err = deriveTerminalSemantics(codec, active, &bad, body)
	require.ErrorIs(t, err, errTerminalD2, "interpreter cannot hide typed native origin")
	body.supplyOrigin[0] ^= 1
	bad.Expected[7] = nil
	bad.Interpret = func(*registrationRecords, *cebBody) ([8][]byte, error) {
		groups := saved
		groups[7] = nil
		return groups, nil
	}
	_, _, err = deriveTerminalSemantics(codec, active, &bad, body)
	require.ErrorIs(t, err, errTerminalD2, "nil semantic group")
}
