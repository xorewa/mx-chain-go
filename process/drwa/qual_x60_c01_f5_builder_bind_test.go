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
	"github.com/multiversx/mx-chain-core-go/hashing/blake2b"
	"github.com/multiversx/mx-chain-go/sharding"
	"github.com/stretchr/testify/require"
)

const (
	x60C01LeavesSHA = "4934759814ba76c5ecc9ab8dd1078fa0ec01854ce8051a66788b9ad8e5263136"
	x60C01F5SHA     = "2bfa05d55ea849f4254c9956d6c8347a13a97381657ba4e13e3a9158669827d2"
	x60C01ClassSHA  = "28dae2f8c73b9120c29d7e940413e58591270cff02feeafaaf32a25c4808f500"
)

type x60C01ReferenceJSON struct {
	Kind        string `json:"kind"`
	IDHex       string `json:"id_hex"`
	VersionHex  string `json:"version_hex"`
	MaterialHex string `json:"material_hex"`
	HashHex     string `json:"hash_hex"`
}

type x60C01LeavesJSON struct {
	BaseCommit                string              `json:"base_commit"`
	BaseTree                  string              `json:"base_tree"`
	SourceArtifactSHA         string              `json:"source_artifact_sha256"`
	Status                    string              `json:"status"`
	SupplyOriginHex           string              `json:"supply_origin_hex"`
	SupplyAuthoritySetIDHex   string              `json:"supply_authority_set_id_hex"`
	SupplyAuthoritySetHashHex string              `json:"supply_authority_set_hash_hex"`
	SupplyAuthoritySetVersion uint64              `json:"supply_authority_set_version"`
	ExpectedAdminStateHashHex *string             `json:"expected_admin_state_hash_hex"`
	TerminalSemanticsHashHex  *string             `json:"terminal_semantics_hash_hex"`
	Manifest                  x60C01ReferenceJSON `json:"manifest"`
	GasSchedule               x60C01ReferenceJSON `json:"gas_schedule"`
	Schema                    x60C01ReferenceJSON `json:"schema"`
}

type x60C01F5JSON struct {
	Status                 string                `json:"status"`
	Scope                  string                `json:"scope"`
	Dependencies           []x60C01ReferenceJSON `json:"dependencies"`
	MaterialBytes          []int                 `json:"material_bytes"`
	AggregateMaterialBytes int                   `json:"aggregate_material_bytes"`
}

type x60C01ClassHeadJSON struct {
	BaseCommit string `json:"base_commit"`
	BaseTree   string `json:"base_tree"`
	Status     string `json:"status"`
	OptionA    struct {
		ProgrammeID string `json:"programme_id_ascii"`
		TokenFamily string `json:"token_family"`
		Nonce       uint64 `json:"nonce"`
		PolicyScope string `json:"policy_scope_ascii"`
		Epoch       uint64 `json:"first_ceb_target_epoch"`
		Transfer    string `json:"transfer_mode_ascii"`
		Supply      struct {
			OriginHex       string  `json:"origin_hex"`
			OriginShard     *uint32 `json:"origin_shard"`
			AuthoritySetHex string  `json:"supply_authority_set_id_hex"`
		} `json:"supply"`
		ClosurePlan string `json:"closure_plan_ascii"`
	} `json:"recommended_option_A"`
	Unbound struct {
		RegisteredToken *string `json:"actual_registered_token_id"`
		CurrentHash     *string `json:"current_ceb_hash_hex"`
		AdminHash       *string `json:"expected_admin_state_hash_hex"`
		TerminalHash    *string `json:"terminal_semantics_hash_hex"`
	} `json:"unbound_native_or_separate_fields"`
}

type x60C01Prepared struct {
	origin, supplySetID, supplySetHash []byte
	supplySetVersion                   uint64
	programmeID, closurePlan           []byte
	targetEpoch                        uint64
	manifest                           LocalDependencyReference
	dependencies                       []LocalDependencyReference
	materials                          [][]byte
}

func x60C01ReadPinned(t *testing.T, name, wantSHA string) []byte {
	t.Helper()
	raw, err := os.ReadFile("testdata/" + name)
	require.NoError(t, err)
	sum := sha256.Sum256(raw)
	require.Equal(t, wantSHA, hex.EncodeToString(sum[:]))
	return raw
}

func x60C01Hex(t *testing.T, value string) []byte {
	t.Helper()
	raw, err := hex.DecodeString(value)
	require.NoError(t, err)
	require.Equal(t, value, hex.EncodeToString(raw), "selected bytes are canonical lowercase hex")
	return raw
}

// The exact F5 proposal is a source of selected fixture bytes. Leaf 2 and
// native D1/D2 digests are deliberately not read from that proposal.
func x60C01Prepare(t *testing.T) x60C01Prepared {
	t.Helper()
	var leaves x60C01LeavesJSON
	require.NoError(t, json.Unmarshal(x60C01ReadPinned(t, "x60_c01_item29_source_leaves.json", x60C01LeavesSHA), &leaves))
	require.Equal(t, "c609e51f31eba549d75a7557ebefec308a52f240", leaves.BaseCommit)
	require.Equal(t, "7a737882a89e78d9ecde317848a03c69673916c5", leaves.BaseTree)
	require.Equal(t, x60C01F5SHA, leaves.SourceArtifactSHA)
	require.Equal(t, "SYNTHETIC_SELECTION_PROPOSAL_ONLY", leaves.Status)
	require.Nil(t, leaves.ExpectedAdminStateHashHex)
	require.Nil(t, leaves.TerminalSemanticsHashHex)
	var class x60C01ClassHeadJSON
	require.NoError(t, json.Unmarshal(x60C01ReadPinned(t, "x60_c01_classhead_candidate.json", x60C01ClassSHA), &class))
	require.Equal(t, leaves.BaseCommit, class.BaseCommit)
	require.Equal(t, leaves.BaseTree, class.BaseTree)
	// X41's independent ADMIT is pinned in the lane evidence. The raw X52
	// source retains its proposal-time status and intentionally null native fields.
	require.Equal(t, "PROPOSAL_PENDING_INDEPENDENT_ADMIT", class.Status)
	require.Equal(t, "synthetic-sp2-03-programme-2", class.OptionA.ProgrammeID)
	require.Equal(t, "FungibleESDT", class.OptionA.TokenFamily)
	require.Zero(t, class.OptionA.Nonce)
	require.Equal(t, "TOKEN_ID_WIDE", class.OptionA.PolicyScope)
	require.EqualValues(t, 1, class.OptionA.Epoch)
	require.Equal(t, c01TransferMode, class.OptionA.Transfer)
	require.Equal(t, "preserve-and-close", class.OptionA.ClosurePlan)
	require.Equal(t, leaves.SupplyOriginHex, class.OptionA.Supply.OriginHex)
	require.Nil(t, class.OptionA.Supply.OriginShard)
	require.Equal(t, leaves.SupplyAuthoritySetIDHex, class.OptionA.Supply.AuthoritySetHex)
	require.Nil(t, class.Unbound.RegisteredToken)
	require.Nil(t, class.Unbound.CurrentHash)
	require.Nil(t, class.Unbound.AdminHash)
	require.Nil(t, class.Unbound.TerminalHash)

	var f5 x60C01F5JSON
	require.NoError(t, json.Unmarshal(x60C01ReadPinned(t, "x60_c01_f5_dependencies.json", x60C01F5SHA), &f5))
	require.Equal(t, "PROPOSAL_ONLY_HOLD_NOT_PACKAGE_INPUT", f5.Status)
	require.Equal(t, "synthetic-localnet-only", f5.Scope)
	require.Len(t, f5.Dependencies, 3)
	require.Len(t, f5.MaterialBytes, 3)
	selected := []x60C01ReferenceJSON{leaves.Manifest, leaves.GasSchedule, leaves.Schema}
	kinds := []string{"manifest-profile", "gas-schedule", "schema"}
	prepared := x60C01Prepared{
		origin:           x60C01Hex(t, leaves.SupplyOriginHex),
		supplySetID:      x60C01Hex(t, leaves.SupplyAuthoritySetIDHex),
		supplySetHash:    x60C01Hex(t, leaves.SupplyAuthoritySetHashHex),
		supplySetVersion: leaves.SupplyAuthoritySetVersion,
		programmeID:      []byte(class.OptionA.ProgrammeID),
		closurePlan:      []byte(class.OptionA.ClosurePlan),
		targetEpoch:      class.OptionA.Epoch,
	}
	require.Len(t, prepared.origin, 32)
	require.Len(t, prepared.supplySetID, 32)
	require.Len(t, prepared.supplySetHash, 32)
	require.Zero(t, prepared.supplySetVersion)
	total := 0
	for i, entry := range f5.Dependencies {
		require.Equal(t, kinds[i], entry.Kind)
		require.Equal(t, selected[i].IDHex, entry.IDHex)
		require.Equal(t, selected[i].VersionHex, entry.VersionHex)
		require.Equal(t, selected[i].MaterialHex, entry.MaterialHex)
		require.Equal(t, selected[i].HashHex, entry.HashHex)
		material := x60C01Hex(t, entry.MaterialHex)
		hash := x60C01Hex(t, entry.HashHex)
		require.Equal(t, hash, blake2b.NewBlake2b().Compute(string(material)))
		require.Equal(t, f5.MaterialBytes[i], len(material))
		require.LessOrEqual(t, len(material), 4096)
		total += len(material)
		ref := LocalDependencyReference{Kind: []byte(entry.Kind), ID: x60C01Hex(t, entry.IDHex),
			Version: x60C01Hex(t, entry.VersionHex), Hash: hash}
		if i == 0 {
			prepared.manifest = ref
		} else {
			prepared.dependencies = append(prepared.dependencies, ref)
		}
		prepared.materials = append(prepared.materials, material)
	}
	require.Equal(t, f5.AggregateMaterialBytes, total)
	require.LessOrEqual(t, total, 4294)
	return prepared
}

type x60C01NativeParameters struct {
	shard                       uint32
	adminDigest, terminalDigest []byte
}

// x60C01BindAvailableLeaves applies the reviewed class and the five
// source/native leaves to an existing test body. It does not select its held
// authority appointment, physical policy fields or current CEB.
func x60C01BindAvailableLeaves(codec *registrationRecords, base *cebBody, selected x60C01Prepared,
	native x60C01NativeParameters) (*cebBody, error) {
	if codec == nil || codec.hasher == nil {
		return nil, errCEBBody
	}
	digestSize := codec.hasher.Size()
	if base == nil || len(selected.origin) != 32 || len(selected.supplySetID) != 32 ||
		len(selected.manifest.Hash) != digestSize || len(selected.dependencies) != 2 || len(selected.programmeID) == 0 ||
		selected.targetEpoch != 1 || !bytes.Equal(selected.closurePlan, []byte("preserve-and-close")) ||
		native.shard >= 3 || len(native.adminDigest) != digestSize || len(native.terminalDigest) != digestSize {
		return nil, errCEBBody
	}
	policy, err := encodeC01PolicyFields(codec)
	if err != nil {
		return nil, err
	}
	bound := *base
	bound.epoch = selected.targetEpoch
	bound.programID = bytes.Clone(selected.programmeID)
	bound.tokenType = uint32(core.Fungible)
	bound.transferMode = bytes.Clone(policy.transferMode)
	bound.capabilityMatrix = bytes.Clone(policy.capabilityMatrix)
	bound.eligibilityPolicy = bytes.Clone(policy.eligibilityPolicy)
	bound.supplyOrigin = bytes.Clone(selected.origin)
	bound.supplyOriginShard = native.shard
	bound.supplyAuthoritySetID = bytes.Clone(selected.supplySetID)
	bound.expectedTokenAdminStateHash = bytes.Clone(native.adminDigest)
	bound.terminalSemanticsHash = bytes.Clone(native.terminalDigest)
	bound.closurePlan = bytes.Clone(selected.closurePlan)
	bound.manifest = selected.manifest
	bound.dependencies = append([]LocalDependencyReference(nil), selected.dependencies...)
	bound.authorities = append([]cebAuthority(nil), base.authorities...)
	sp238SortCEB(&bound) // the one CEB encoder orders by framed identity
	return &bound, nil
}

func TestQualX60C01F5BuilderSelectedLeavesAtNativeDependencyWriter(t *testing.T) {
	selected := x60C01Prepare(t)
	store := qualRegistrationStore(t, 0)
	gate := sp238Gate(t, store)
	references := append([]LocalDependencyReference{selected.manifest}, selected.dependencies...)
	for i, ref := range references {
		material := selected.materials[i]
		require.NoError(t, gate.installDependency(ref, material))
		key, err := gate.codec.frame(ref.Kind, ref.ID, ref.Version)
		require.NoError(t, err)
		_, got, err := gate.replica(append([]byte(currentLocalDependencyPrefix), key...))
		require.NoError(t, err)
		require.Equal(t, material, got)
		journal := store.JournalLen()
		changed := bytes.Clone(material)
		changed[len(changed)-1] ^= 1
		require.ErrorIs(t, gate.installDependency(ref, changed), errCurrentLocalDependency)
		require.Equal(t, journal, store.JournalLen())
	}
}

func TestQualX60C01NativeParametersAtInstalledCEBConsumers(t *testing.T) {
	selected := x60C01Prepare(t)
	var shard uint32
	for self := uint32(0); self < 3; self++ {
		coordinator, err := sharding.NewMultiShardCoordinator(3, self)
		require.NoError(t, err)
		got := coordinator.ComputeId(selected.origin) // leaf 2: native derivation, never the proposal's field
		require.EqualValues(t, 1, got)
		shard = got
	}
	codec := sp238CEBCodec(t)
	fixture := sp238NewCEB(t, "TOKEN-abcdef", 1, "preserve-and-close", nil)
	native := x60C01NativeParameters{shard: shard,
		adminDigest:    fixture.body.expectedTokenAdminStateHash,
		terminalDigest: fixture.body.terminalSemanticsHash}
	// These two digests are existing synthetic test-vector bytes. Actual C01
	// binding remains held for X38/X57 native readbacks; no digest is selected.
	for _, absent := range []x60C01NativeParameters{
		{shard: shard, terminalDigest: native.terminalDigest},
		{shard: shard, adminDigest: native.adminDigest},
		{shard: 3, adminDigest: native.adminDigest, terminalDigest: native.terminalDigest},
	} {
		bound, e := x60C01BindAvailableLeaves(codec, fixture.body, selected, absent)
		require.ErrorIs(t, e, errCEBBody)
		require.Nil(t, bound)
	}
	bound, err := x60C01BindAvailableLeaves(codec, fixture.body, selected, native)
	require.NoError(t, err)
	require.Equal(t, fixture.body.supplyOrigin, bytes.Repeat([]byte{7}, 32), "the input fixture was not mutated")
	raw, err := encodeCEB(codec, bound)
	require.NoError(t, err)
	decoder, err := newCEBDecoder(codec)
	require.NoError(t, err)
	pointer, err := codec.frame(binary.BigEndian.AppendUint64(nil, bound.epoch), codec.hasher.Compute(string(raw)))
	require.NoError(t, err)
	require.NoError(t, decoder.VerifyCurrent(bound.token, pointer, raw))
	require.Equal(t, selected.targetEpoch, bound.epoch)
	require.Equal(t, selected.programmeID, bound.programID)
	require.EqualValues(t, core.Fungible, bound.tokenType)
	require.Equal(t, []byte(c01TransferMode), bound.transferMode)
	require.NotEmpty(t, bound.capabilityMatrix)
	require.NotEmpty(t, bound.eligibilityPolicy)
	policy, err := decodeC01PolicyData(codec, bound)
	require.NoError(t, err)
	require.Equal(t, c01TransferMode, policy.transferMode)
	admin, err := decoder.AdminState(raw)
	require.NoError(t, err)
	require.Equal(t, selected.origin, admin.supplyOrigin)
	require.Equal(t, shard, admin.supplyOriginShard)
	require.Equal(t, native.adminDigest, admin.expectedStateHash)
	lifecycle, err := decoder.LifecycleFields(raw)
	require.NoError(t, err)
	require.Equal(t, selected.origin, lifecycle.supplyOrigin)
	require.Equal(t, shard, lifecycle.supplyOriginShard)
	refs, err := decoder.Dependencies(raw)
	require.NoError(t, err)
	require.Contains(t, refs, selected.manifest)
	for i, ref := range selected.dependencies {
		require.Contains(t, refs, ref)
		require.NoError(t, decoder.VerifyDependency(ref, selected.materials[i+1]))
		changed := bytes.Clone(selected.materials[i+1])
		changed[0] ^= 1
		require.ErrorIs(t, decoder.VerifyDependency(ref, changed), errCEBBody)
	}
	decoded, err := decodeCEB(codec, raw)
	require.NoError(t, err)
	require.Equal(t, selected.programmeID, decoded.programID)
	require.Equal(t, bound.transferMode, decoded.transferMode)
	require.Equal(t, bound.capabilityMatrix, decoded.capabilityMatrix)
	require.Equal(t, native.terminalDigest, decoded.terminalSemanticsHash)
	require.Equal(t, selected.supplySetID, decoded.supplyAuthoritySetID)
	// Install the structural body and selected descriptor materials, but no
	// authority material or current pointer. The admitted prospective head
	// rule does not produce a current CEB before genuine native activation.
	store := qualRegistrationStore(t, 0)
	gate := sp238Gate(t, store)
	for i, ref := range append([]LocalDependencyReference{selected.manifest}, selected.dependencies...) {
		require.NoError(t, gate.installDependency(ref, selected.materials[i]))
	}
	bodyHash, err := gate.installBody(bound.token, bound.epoch, raw)
	require.NoError(t, err)
	require.Equal(t, codec.hasher.Compute(string(raw)), bodyHash)
	tokenKey, err := gate.codec.frame(bound.token)
	require.NoError(t, err)
	_, current, err := gate.replica(append([]byte(currentLocalPointerPrefix), tokenKey...))
	require.NoError(t, err)
	require.Empty(t, current)
	commitment, err := LocalDependencyCommitment(codec.hasher, bound.references())
	require.NoError(t, err)
	journal := store.JournalLen()
	require.ErrorIs(t, gate.VerifyCurrent(bound.token, bound.epoch, bodyHash, commitment), errCurrentLocalDependency)
	require.Equal(t, journal, store.JournalLen())
}
