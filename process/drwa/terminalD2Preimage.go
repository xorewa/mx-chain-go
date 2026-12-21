package drwa

import (
	"bytes"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"

	"github.com/multiversx/mx-chain-core-go/core"
	"github.com/multiversx/mx-chain-core-go/core/check"
	"github.com/multiversx/mx-chain-core-go/hashing/blake2b"
)

var errTerminalD2 = errors.New("terminal D2 owning interpretation unavailable or inconsistent")

// terminalD2Profile is the one swap point for the versioned synthetic owning
// interpretation. X56 ADMITted v1 (x56-review-x57-terminal-profile-20261213/
// VERDICT.md); the Owner216-corrected v2 selection is PENDING X56 re-ADMIT
// (x57-c2j-terminal-preimage-20261213/r3-owner216/AMENDMENT_FOR_REVIEW.md).
// SYNTHETIC — localnet/in-process only; does not satisfy any authentic-source
// requirement (entry 296). Interpret is supplied by the owning profile;
// nil refuses. This component does not select a production network profile,
// admit a CEB, or change ordinary paths.
type terminalD2Profile struct {
	ID, Version                          []byte
	Programme, TokenType, ManagerProfile []byte
	ActiveDigest                         [32]byte
	Manifest                             LocalDependencyReference
	Material                             []byte
	Selection                            []byte
	SelectionSHA                         [32]byte
	Interpret                            func(*registrationRecords, *cebBody) ([8][]byte, error)
	Expected                             [8][]byte
	sealed                               bool
}

// newTerminalD2Profile detaches the selected profile material and binding
// from caller-owned CEB buffers. A later mutation of a candidate body cannot
// rewrite the reference against which that same candidate is checked.
func newTerminalD2Profile(input terminalD2Profile) (*terminalD2Profile, error) {
	if len(input.ID) == 0 || len(input.Version) == 0 || len(input.Manifest.ID) == 0 ||
		len(input.Manifest.Version) == 0 || len(input.Manifest.Hash) != 32 ||
		len(input.Material) == 0 || len(input.Selection) == 0 || input.Interpret == nil ||
		sha256.Sum256(input.Selection) != input.SelectionSHA {
		return nil, errTerminalD2
	}
	// PROFILE_SPEC.json is the one swap parameter; a pending amendment stays
	// test-only until independent re-ADMIT.
	// Parsing binds identity and exact C01 manifest; it does not silently
	// select its pending interpretation or any production network profile.
	var selected struct {
		ProfileID          string   `json:"profile_id"`
		VersionHex         string   `json:"version_hex"`
		CanonicalGroupsHex []string `json:"canonical_groups_hex"`
		Scope              struct {
			Programme      string `json:"programme"`
			TokenType      string `json:"token_type"`
			ManagerProfile string `json:"manager_property_profile"`
			Kind           string `json:"ceb_manifest_kind"`
			ID             string `json:"ceb_manifest_id_ascii"`
			Version        string `json:"ceb_manifest_version_hex"`
			Hash           string `json:"ceb_manifest_material_blake2b256_hex"`
		} `json:"scope"`
	}
	if json.Unmarshal(input.Selection, &selected) != nil || len(selected.CanonicalGroupsHex) != 8 || selected.ProfileID != string(input.ID) ||
		selected.Scope.Programme == "" || selected.Scope.TokenType == "" || selected.Scope.ManagerProfile == "" ||
		selected.Scope.Kind != string(input.Manifest.Kind) || selected.Scope.ID != string(input.Manifest.ID) ||
		selected.VersionHex != hex.EncodeToString(input.Version) ||
		selected.Scope.Version != hex.EncodeToString(input.Manifest.Version) ||
		selected.Scope.Hash != hex.EncodeToString(input.Manifest.Hash) {
		return nil, errTerminalD2
	}
	input.Programme = []byte(selected.Scope.Programme)
	input.TokenType = []byte(selected.Scope.TokenType)
	input.ManagerProfile = []byte(selected.Scope.ManagerProfile)
	for i, value := range selected.CanonicalGroupsHex {
		group, err := hex.DecodeString(value)
		if err != nil || len(group) == 0 {
			return nil, errTerminalD2
		}
		input.Expected[i] = group
	}
	input.ID = bytes.Clone(input.ID)
	input.Version = bytes.Clone(input.Version)
	input.Manifest = LocalDependencyReference{Kind: bytes.Clone(input.Manifest.Kind),
		ID: bytes.Clone(input.Manifest.ID), Version: bytes.Clone(input.Manifest.Version),
		Hash: bytes.Clone(input.Manifest.Hash)}
	input.Material = bytes.Clone(input.Material)
	input.Selection = bytes.Clone(input.Selection)
	input.sealed = true
	return &input, nil
}

// deriveTerminalSemantics computes the prospective D2 preimage from the
// supplied CEB under a verified current profile identity. It does not accept
// a stored hash as a substitute for interpreting the fields. The actual
// current CEB consumer is verifyCurrentTerminalSemantics below.
func deriveTerminalSemantics(codec *registrationRecords, active ActiveProfileCommitmentReader,
	profile *terminalD2Profile, body *cebBody) ([]byte, []byte, error) {
	if codec == nil || codec.hasher == nil || body == nil || profile == nil || check.IfNil(active) ||
		!profile.sealed || profile.Interpret == nil || len(profile.ID) == 0 || len(profile.Version) == 0 ||
		len(profile.Manifest.Hash) != 32 || len(profile.Material) == 0 ||
		!bytes.Equal(profile.Manifest.Kind, []byte(cebManifestKind)) ||
		!bytes.Equal(profile.Manifest.ID, body.manifest.ID) ||
		!bytes.Equal(profile.Manifest.Version, body.manifest.Version) ||
		!bytes.Equal(profile.Manifest.Hash, body.manifest.Hash) ||
		!bytes.Equal(blake2b.NewBlake2b().Compute(string(profile.Material)), profile.Manifest.Hash) {
		return nil, nil, errTerminalD2
	}
	current, err := active.ReadVerifiedActiveProfileDigest()
	if err != nil {
		return nil, nil, keepNodeLocalFault(err, errTerminalD2)
	}
	if current != profile.ActiveDigest || current == [32]byte{} {
		return nil, nil, errTerminalD2
	}
	if !bytes.Equal(body.programID, profile.Programme) ||
		core.ESDTType(body.tokenType).String() != string(profile.TokenType) ||
		string(profile.ManagerProfile) != cebManagerProfile ||
		(body.terminalBurnWithoutOriginSignature != bytes.Equal(body.closurePlan, []byte(syntheticBurnAndRetire))) ||
		(!bytes.Equal(body.closurePlan, []byte(syntheticPreserveAndClose)) &&
			!bytes.Equal(body.closurePlan, []byte(syntheticBurnAndRetire))) {
		return nil, nil, errTerminalD2
	}
	groups, err := profile.Interpret(codec, body)
	if err != nil {
		return nil, nil, errTerminalD2
	}
	for i, group := range groups {
		if !bytes.Equal(group, profile.Expected[i]) {
			return nil, nil, errTerminalD2
		}
	}
	// These four CEB facts are typed by the installed native reader. Bind the
	// profile's projection to them even if a profile interpreter is defective.
	typeGroup, err := codec.frame([]byte(core.ESDTType(body.tokenType).String()), []byte(cebManagerProfile))
	if err != nil {
		return nil, nil, errTerminalD2
	}
	originGroup, err := codec.frame(body.supplyOrigin, binary.BigEndian.AppendUint32(nil, body.supplyOriginShard))
	if err != nil {
		return nil, nil, errTerminalD2
	}
	burn := byte(0)
	if body.terminalBurnWithoutOriginSignature {
		burn = 1
	}
	if !bytes.Equal(groups[0], typeGroup) || !bytes.Equal(groups[1], body.closurePlan) ||
		!bytes.Equal(groups[3], originGroup) || !bytes.Equal(groups[4], []byte{burn}) ||
		len(body.supplyOrigin) != 32 || body.epoch == 0 || len(body.token) == 0 {
		return nil, nil, errTerminalD2
	}
	fields := make([][]byte, 0, 9)
	fields = append(fields, profile.ID)
	for _, group := range groups {
		if group == nil {
			return nil, nil, errTerminalD2
		}
		fields = append(fields, bytes.Clone(group))
	}
	// The profile admits only the native Batch field-1 wire representation.
	// Reject a marshalizer that appends unknown fields, reorders entries or
	// writes a non-minimal/duplicate protobuf encoding.
	preimage, err := codec.frameBatch(true, fields...)
	if err != nil {
		return nil, nil, errTerminalD2
	}
	decoded, err := codec.unframeBatch(true, preimage, len(fields))
	if err != nil {
		return nil, nil, errTerminalD2
	}
	for index := range fields {
		if !bytes.Equal(decoded[index], fields[index]) {
			return nil, nil, errTerminalD2
		}
	}
	return preimage, blake2b.NewBlake2b().Compute(string(preimage)), nil
}

// verifyTerminalSemantics rejects a stored D2 commitment that differs from
// the profile-owned native recomputation. It does not authorize retirement.
func verifyTerminalSemantics(codec *registrationRecords, active ActiveProfileCommitmentReader,
	profile *terminalD2Profile, body *cebBody) error {
	_, digest, err := deriveTerminalSemantics(codec, active, profile, body)
	if err != nil || !bytes.Equal(digest, body.terminalSemanticsHash) {
		return errTerminalD2
	}
	return nil
}

// verifyCurrentTerminalSemantics consumes the exact native current CEB and
// its locally verified manifest, then revalidates the state and active
// profile. It mutates no state and is not wired into admission or token flow.
func verifyCurrentTerminalSemantics(gate *LocalDependencyGate, active ActiveProfileCommitmentReader,
	profile *terminalD2Profile, token []byte, epoch uint64) error {
	if gate == nil || gate.current == nil || profile == nil || check.IfNil(active) {
		return errTerminalD2
	}
	view, _, err := gate.verifiedCurrentEpoch(token, epoch)
	if err != nil {
		return keepNodeLocalFault(err, errTerminalD2)
	}
	body, err := decodeCEB(gate.codec, view.body)
	if err != nil || !bytes.Equal(body.token, token) || body.epoch != epoch {
		return errTerminalD2
	}
	manifest, err := readCurrentManifestProfileData(view, body)
	if err != nil || !bytes.Equal(manifest.material, profile.Material) ||
		!bytes.Equal(manifest.reference.ID, profile.Manifest.ID) ||
		!bytes.Equal(manifest.reference.Version, profile.Manifest.Version) ||
		!bytes.Equal(manifest.reference.Hash, profile.Manifest.Hash) {
		return errTerminalD2
	}
	if err = verifyTerminalSemantics(gate.codec, active, profile, body); err != nil {
		return err
	}
	if err = gate.current.revalidate(view); err != nil {
		return keepNodeLocalFault(err, errTerminalD2)
	}
	current, err := active.ReadVerifiedActiveProfileDigest()
	if err != nil {
		return keepNodeLocalFault(err, errTerminalD2)
	}
	if current != profile.ActiveDigest {
		return errTerminalD2
	}
	return nil
}
