package main

import (
	"bytes"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"path/filepath"
	"reflect"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/multiversx/mx-chain-core-go/data/batch"
	"github.com/multiversx/mx-chain-core-go/marshal"
	"github.com/multiversx/mx-chain-go/config"
	coreFactory "github.com/multiversx/mx-chain-go/factory/core"
	"github.com/multiversx/mx-chain-go/process/drwa"
	storageFactory "github.com/multiversx/mx-chain-go/storage/factory"
	"github.com/pelletier/go-toml"
	"github.com/syndtr/goleveldb/leveldb/opt"
)

var (
	errDRWAStartupRecord      = errors.New("invalid pinned DRWA startup record")
	errDRWAOriginalProvenance = errors.New("original DRWA generation provenance unavailable")
)

// These types are the proposed local synthetic startup transport. They are not
// a protocol frame, a release commitment algorithm, or an authority provider.
type drwaStartupMember struct {
	Path   string
	SHA256 string
	Bytes  int64
}

type drwaStartupRole struct {
	WorkingDirectory, OriginalDatabasePath string
	MainConfig                             drwaStartupMember
	NativeHistory                          config.DRWANativeHistoryLimits
	Provenance                             drwaStartupMember
}

type drwaStartupRecordInput struct {
	OriginalReleaseWaitMilliseconds                 int64
	OriginalReleaseMaxBytes                         int64
	recordDigest                                    [32]byte
	Mode, ChainID                                   string
	GenesisEpoch                                    *uint32
	Nodes, Overlay, Profile, Release                drwaStartupMember
	Predecessor                                     drwaStartupMember
	Roles                                           []drwaStartupRole
	MinimumMaxEverTokens, MinimumRegistryProofBytes uint64
	Limits                                          config.DRWAInitialProgrammeLimits
	Programmes                                      []config.DRWAInitialProgrammeInput
	Identity                                        config.DRWADeploymentIdentityConfig
}

func drwaStartupDigest(text string) ([32]byte, error) {
	var value [32]byte
	digest, err := hex.DecodeString(text)
	if err != nil || len(digest) != len(value) || hex.EncodeToString(digest) != text {
		return value, errDRWAStartupRecord
	}
	copy(value[:], digest)
	if value == [32]byte{} {
		return value, errDRWAStartupRecord
	}
	return value, nil
}

func readDRWAStartupMember(member drwaStartupMember) ([]byte, [32]byte, error) {
	digest, err := drwaStartupDigest(member.SHA256)
	if err != nil {
		return nil, digest, err
	}
	raw, err := coreFactory.ReadDRWAPinnedStartupInput(member.Path, digest, member.Bytes)
	if err != nil || int64(len(raw)) != member.Bytes {
		return nil, digest, errDRWAStartupRecord
	}
	return raw, digest, nil
}

// The startup record's existing pinned member shape carries the independent
// V1 capture bytes. Full identity and genesis comparisons remain with the
// native provenance reader after the role and retained store are opened.
func readDRWAPersistedProvenance(member drwaStartupMember) ([32]byte, uint32, error) {
	const tag = "DRWA_ORIGINAL_GENERATION_PROVENANCE_V1"
	var none [32]byte
	if member.Bytes <= 0 || member.Bytes > int64(opt.DefaultWriteBuffer-len(tag)-8) {
		return none, 0, errDRWAStartupRecord
	}
	raw, pin, err := readDRWAStartupMember(member)
	if err != nil {
		return none, 0, errDRWAStartupRecord
	}
	var record batch.Batch
	m := &marshal.GogoProtoMarshalizer{}
	if err = m.Unmarshal(&record, raw); err != nil || len(record.Data) < 9 || string(record.Data[0]) != tag ||
		len(record.Data[3]) != 4 || len(record.Data[4]) != 4 || len(record.Data[5]) != sha256.Size ||
		len(record.Data[6]) != 8 {
		return none, 0, errDRWAStartupRecord
	}
	count := binary.BigEndian.Uint32(record.Data[3])
	role := binary.BigEndian.Uint32(record.Data[4])
	if count == 0 || count == ^uint32(0) || count > uint32(len(record.Data)) ||
		len(record.Data) != int(count)+8 || (role >= count && role != ^uint32(0)) ||
		binary.BigEndian.Uint64(record.Data[6]) == 0 {
		return none, 0, errDRWAStartupRecord
	}
	for _, field := range record.Data {
		if len(field) == 0 {
			return none, 0, errDRWAStartupRecord
		}
	}
	canonical, err := m.Marshal(&record)
	if err != nil || !bytes.Equal(canonical, raw) {
		return none, 0, errDRWAStartupRecord
	}
	return pin, role, nil
}

// Kept for callers that need only the independently pinned capture digest.
func readDRWAPersistedProvenancePin(member drwaStartupMember) ([32]byte, error) {
	pin, _, err := readDRWAPersistedProvenance(member)
	return pin, err
}

// selectDRWAStartupRole binds the chosen sealed role to the path the native
// core will use after the CLI has applied any working or database directory flag.
func selectDRWAStartupRole(roles []drwaStartupRole, flags *config.ContextFlagsConfig, chainID, mainConfig string) (*drwaStartupRole, error) {
	if !filepath.IsAbs(flags.DbDir) || filepath.Clean(flags.DbDir) != flags.DbDir {
		return nil, errDRWAStartupRecord
	}
	paths, err := storageFactory.CreatePathManager(storageFactory.ArgCreatePathManager{
		WorkingDir: flags.DbDir, ChainID: chainID,
	})
	if err != nil {
		return nil, err
	}

	var selected *drwaStartupRole
	workingDirs := make(map[string]struct{}, len(roles))
	databasePaths := make(map[string]struct{}, len(roles))
	for i := range roles {
		entry := &roles[i]
		if !filepath.IsAbs(entry.WorkingDirectory) || filepath.Clean(entry.WorkingDirectory) != entry.WorkingDirectory ||
			!filepath.IsAbs(entry.OriginalDatabasePath) || filepath.Clean(entry.OriginalDatabasePath) != entry.OriginalDatabasePath {
			return nil, errDRWAStartupRecord
		}
		if _, used := workingDirs[entry.WorkingDirectory]; used {
			return nil, errDRWAStartupRecord
		}
		if _, used := databasePaths[entry.OriginalDatabasePath]; used {
			return nil, errDRWAStartupRecord
		}
		workingDirs[entry.WorkingDirectory] = struct{}{}
		databasePaths[entry.OriginalDatabasePath] = struct{}{}
		if entry.WorkingDirectory == flags.WorkingDir {
			selected = entry
		}
	}
	if selected == nil || selected.MainConfig.Path != mainConfig || selected.OriginalDatabasePath != paths.DatabasePath() {
		return nil, errDRWAStartupRecord
	}
	return selected, nil
}

func matchDRWAStartupNodes(cfg *config.Configs, member drwaStartupMember) error {
	if cfg.NodesConfig == nil || cfg.GeneralConfig.Hardfork.AfterHardFork ||
		member.Path != cfg.ConfigurationPathsHolder.Nodes {
		return errDRWAStartupRecord
	}
	raw, _, err := readDRWAStartupMember(member)
	if err != nil {
		return err
	}
	var sealed config.NodesConfig
	if err = json.Unmarshal(raw, &sealed); err != nil || sealed.StartTime <= 0 || !reflect.DeepEqual(&sealed, cfg.NodesConfig) {
		return errDRWAStartupRecord
	}
	return nil
}

// checkDRWAStartupDeclaration checks one pinned outer object and just the
// exact keys this ingress interprets. Unconsumed values keep their native shape.
func checkDRWAStartupDeclaration(raw []byte, required ...string) error {
	decoder := json.NewDecoder(bytes.NewReader(raw))
	token, err := decoder.Token()
	if err != nil || token != json.Delim('{') {
		return errDRWAStartupRecord
	}
	seen := make(map[string]struct{})
	for decoder.More() {
		keyToken, err := decoder.Token()
		key, ok := keyToken.(string)
		if err != nil || !ok {
			return errDRWAStartupRecord
		}
		if _, duplicate := seen[key]; duplicate {
			return errDRWAStartupRecord
		}
		seen[key] = struct{}{}
		for _, field := range required {
			if key != field && strings.EqualFold(key, field) {
				return errDRWAStartupRecord
			}
		}
		var value json.RawMessage
		if err = decoder.Decode(&value); err != nil {
			return errDRWAStartupRecord
		}
	}
	token, err = decoder.Token()
	if err != nil || token != json.Delim('}') {
		return errDRWAStartupRecord
	}
	if _, err = decoder.Token(); err != io.EOF {
		return errDRWAStartupRecord
	}
	for _, field := range required {
		if _, ok := seen[field]; !ok {
			return errDRWAStartupRecord
		}
	}
	return nil
}

// readDRWAStartupActionClasses selects the optional exact declaration from
// the already checked pinned profile. An absent or empty list retains the
// classless genesis layout. A present list must use the native class fields
// without aliases, duplicate keys or implicit field values. Genesis remains
// the sole owner of canonical ordering, subject rules and encoded bounds.
func readDRWAStartupActionClasses(profile []byte) ([]config.DRWAActionClass, error) {
	var declarations map[string]json.RawMessage
	if err := json.Unmarshal(profile, &declarations); err != nil {
		return nil, errDRWAStartupRecord
	}
	const field = "action_classes"
	for name := range declarations {
		if name != field && strings.EqualFold(name, field) {
			return nil, errDRWAStartupRecord
		}
	}
	raw, present := declarations[field]
	if !present {
		return nil, nil
	}
	var entries []json.RawMessage
	if err := json.Unmarshal(raw, &entries); err != nil || entries == nil {
		return nil, errDRWAStartupRecord
	}
	var classes []config.DRWAActionClass
	for _, entry := range entries {
		if checkDRWAStartupDeclaration(entry, "Name", "SubjectKind", "TokenAffecting") != nil {
			return nil, errDRWAStartupRecord
		}
		var selected struct {
			Name           *string
			SubjectKind    *uint8
			TokenAffecting *bool
		}
		decoder := json.NewDecoder(bytes.NewReader(entry))
		decoder.DisallowUnknownFields()
		if err := decoder.Decode(&selected); err != nil || selected.Name == nil ||
			selected.SubjectKind == nil || selected.TokenAffecting == nil {
			return nil, errDRWAStartupRecord
		}
		classes = append(classes, config.DRWAActionClass{
			Name: *selected.Name, SubjectKind: *selected.SubjectKind, TokenAffecting: *selected.TokenAffecting,
		})
	}
	return classes, nil
}

// readDRWAStartupMinimum joins the sealed experimental profile and release
// declarations to the exact typed operands the native genesis path consumes.
func readDRWAStartupMinimum(record drwaStartupRecordInput) (config.DRWAMinimumGenesis, *config.DRWAProfileParams, error) {
	var minimum config.DRWAMinimumGenesis
	profile, profileDigest, err := readDRWAStartupMember(record.Profile)
	if err != nil {
		return minimum, nil, err
	}
	release, releaseDigest, err := readDRWAStartupMember(record.Release)
	if err != nil {
		return minimum, nil, err
	}
	if checkDRWAStartupDeclaration(profile, "max_ever_regulated_tokens", "registry_proof_bytes") != nil ||
		checkDRWAStartupDeclaration(release, "profile_sha256") != nil {
		return minimum, nil, errDRWAStartupRecord
	}
	var selected struct {
		MaxEverTokens      *uint64 `json:"max_ever_regulated_tokens"`
		RegistryProofBytes *uint64 `json:"registry_proof_bytes"`
	}
	var linked struct {
		ProfileSHA256 *string `json:"profile_sha256"`
	}
	if json.Unmarshal(profile, &selected) != nil || json.Unmarshal(release, &linked) != nil ||
		linked.ProfileSHA256 == nil || *linked.ProfileSHA256 != hex.EncodeToString(profileDigest[:]) ||
		selected.MaxEverTokens == nil || *selected.MaxEverTokens != record.MinimumMaxEverTokens ||
		selected.RegistryProofBytes == nil || *selected.RegistryProofBytes != record.MinimumRegistryProofBytes {
		return minimum, nil, errDRWAStartupRecord
	}
	classes, err := readDRWAStartupActionClasses(profile)
	if err != nil {
		return minimum, nil, err
	}
	params, err := config.DecodeDRWAProfileParams(profile, profileDigest)
	if err != nil {
		return minimum, nil, errors.Join(errDRWAStartupRecord, err)
	}
	minimum = config.DRWAMinimumGenesis{
		ProfileDigest: profileDigest, ReleaseDigest: releaseDigest,
		MaxEverTokens: *selected.MaxEverTokens, RegistryProofBytes: *selected.RegistryProofBytes,
		ActionClasses: classes,
	}
	if err = drwa.ValidateInitialProgrammeMinimum(minimum); err != nil {
		return config.DRWAMinimumGenesis{}, nil, err
	}
	return minimum, params, nil
}

// readDRWAStartupReleaseBinary consumes the already-defined node member
// of the pinned release declaration. Older declarations that do not carry
// this member cannot furnish an executed-release observation.
func readDRWAStartupReleaseBinary(member drwaStartupMember) (config.DRWAStartupReleaseBinary, error) {
	var none config.DRWAStartupReleaseBinary
	raw, _, err := readDRWAStartupMember(member)
	if err != nil || checkDRWAStartupDeclaration(raw, "profile_sha256") != nil {
		return none, errDRWAStartupRecord
	}
	var fields map[string]json.RawMessage
	if json.Unmarshal(raw, &fields) != nil {
		return none, errDRWAStartupRecord
	}
	members, present := fields["binary_members"]
	for name := range fields {
		if name != "binary_members" && strings.EqualFold(name, "binary_members") {
			return none, errDRWAStartupRecord
		}
	}
	if !present {
		return none, nil
	}
	if checkDRWAStartupDeclaration(members, "node") != nil {
		return none, errDRWAStartupRecord
	}
	var binaries map[string]json.RawMessage
	if json.Unmarshal(members, &binaries) != nil ||
		checkDRWAStartupDeclaration(binaries["node"], "binary_sha256", "bytes") != nil {
		return none, errDRWAStartupRecord
	}
	var node struct {
		Digest string `json:"binary_sha256"`
		Bytes  int64  `json:"bytes"`
	}
	if json.Unmarshal(binaries["node"], &node) != nil || node.Bytes <= 0 {
		return none, errDRWAStartupRecord
	}
	pin, err := drwaStartupDigest(node.Digest)
	if err != nil {
		return none, err
	}
	return config.DRWAStartupReleaseBinary{Digest: pin, Bytes: node.Bytes}, nil
}

// Read before logging or startup. A pinned file and an empty adapter
// cannot prove first use of the selected backing store across processes.
func readDRWAStartupRecord(anchor string) (*drwaStartupRecordInput, error) {
	if anchor == "" {
		return nil, nil
	}
	hash, remainder, found := strings.Cut(anchor, ":")
	size, path, restFound := strings.Cut(remainder, ":")
	limit, err := strconv.ParseInt(size, 10, 64)
	if !found || !restFound || err != nil || limit <= 0 || strconv.FormatInt(limit, 10) != size {
		return nil, errDRWAStartupRecord
	}
	raw, digest, err := readDRWAStartupMember(drwaStartupMember{Path: path, SHA256: hash, Bytes: limit})
	if err != nil {
		return nil, err
	}
	var record drwaStartupRecordInput
	if err = toml.NewDecoder(bytes.NewReader(raw)).Strict(true).Decode(&record); err != nil {
		return nil, errDRWAStartupRecord
	}
	switch record.Mode {
	case "original":
		const maxMillis = int64(1<<63-1) / int64(time.Millisecond)
		if record.Predecessor != (drwaStartupMember{}) || record.OriginalReleaseWaitMilliseconds <= 0 || record.OriginalReleaseWaitMilliseconds > maxMillis ||
			record.OriginalReleaseMaxBytes <= 0 || record.OriginalReleaseMaxBytes == int64(1<<63-1) {
			return nil, errDRWAOriginalProvenance
		}
		record.recordDigest = digest
		return &record, nil
	case "persisted":
		if record.OriginalReleaseWaitMilliseconds != 0 || record.OriginalReleaseMaxBytes != 0 {
			return nil, errDRWAStartupRecord
		}
		record.recordDigest = digest
		return &record, nil
	default:
		return nil, errDRWAStartupRecord
	}
}

// startupConfiguration decodes the exact pinned role member using the same
// TOML configuration type as native loading. This is not a default history.
func startupConfiguration(record *drwaStartupRecordInput, role *drwaStartupRole) (*config.DRWAStartupConfiguration, error) {
	raw, pin, err := readDRWAStartupMember(role.MainConfig)
	if err != nil {
		return nil, err
	}
	var main config.Config
	if err = toml.Unmarshal(raw, &main); err != nil || main.Hardfork.AfterHardFork || main.HardforkRecoveryCheckpoint.Enabled {
		return nil, errDRWAStartupRecord
	}
	if !slices.Equal(main.GeneralSettings.DRWAInitialProgrammeInputs, record.Programmes) {
		return nil, errDRWAStartupRecord
	}
	// The restart may omit only the genesis-only input list. Pin the full
	// original bytes independently and compare the remaining typed config.
	main.GeneralSettings.DRWAInitialProgrammeInputs = nil
	canonical, err := json.Marshal(&main)
	if err != nil {
		return nil, errDRWAStartupRecord
	}
	binary, err := readDRWAStartupReleaseBinary(record.Release)
	if err != nil {
		return nil, err
	}
	return &config.DRWAStartupConfiguration{RecordDigest: record.recordDigest, MainConfigDigest: pin,
		RestartConfigDigest: sha256.Sum256(canonical), Exclusions: main.HardforkRoundExclusions, ReleaseBinary: binary}, nil
}

func predecessorConfiguration(cfg *config.Configs, record *drwaStartupRecordInput) (*config.DRWAStartupConfiguration, error) {
	member := record.Predecessor
	prior, err := readDRWAStartupRecord(fmt.Sprintf("%s:%d:%s", member.SHA256, member.Bytes, member.Path))
	if err != nil || prior == nil || prior.Mode != "original" || len(prior.Programmes) == 0 || prior.ChainID != record.ChainID ||
		prior.GenesisEpoch == nil || record.GenesisEpoch == nil || *prior.GenesisEpoch != *record.GenesisEpoch || !reflect.DeepEqual(prior.Identity, record.Identity) ||
		!reflect.DeepEqual(prior.Limits, record.Limits) || prior.Profile != record.Profile || prior.Release != record.Release || prior.Overlay != record.Overlay || prior.Nodes != record.Nodes ||
		prior.MinimumMaxEverTokens != record.MinimumMaxEverTokens || prior.MinimumRegistryProofBytes != record.MinimumRegistryProofBytes {
		return nil, errDRWAStartupRecord
	}
	for _, role := range prior.Roles {
		if role.WorkingDirectory != cfg.FlagsConfig.WorkingDir {
			continue
		}
		selected, e := selectDRWAStartupRole(prior.Roles, cfg.FlagsConfig, record.ChainID, role.MainConfig.Path)
		if e != nil {
			return nil, e
		}
		if selected.NativeHistory != (config.DRWANativeHistoryLimits{}) {
			at := slices.IndexFunc(record.Roles, func(current drwaStartupRole) bool {
				return current.WorkingDirectory == selected.WorkingDirectory
			})
			if at < 0 || record.Roles[at].NativeHistory != selected.NativeHistory {
				return nil, errDRWAStartupRecord
			}
		}
		return startupConfiguration(prior, selected)
	}
	return nil, errDRWAStartupRecord
}

func bindDRWAStartupRecord(cfg *config.Configs, record *drwaStartupRecordInput) error {
	if record == nil {
		if cfg != nil && cfg.FlagsConfig != nil && cfg.FlagsConfig.DRWAStartupProfileParams != nil {
			return errDRWAOriginalProvenance
		}
		if cfg != nil && cfg.GeneralConfig != nil && len(cfg.GeneralConfig.GeneralSettings.DRWAInitialProgrammeInputs) != 0 {
			return errDRWAOriginalProvenance
		}
		return nil
	}
	original := record.Mode == "original"
	if !original && record.Mode != "persisted" || original != (len(record.Programmes) != 0) {
		return errDRWAStartupRecord
	}
	if cfg == nil || cfg.GeneralConfig == nil || cfg.FlagsConfig == nil || cfg.ConfigurationPathsHolder == nil ||
		record.ChainID == "" || record.ChainID != cfg.GeneralConfig.GeneralSettings.ChainID ||
		record.GenesisEpoch == nil || *record.GenesisEpoch != cfg.GeneralConfig.EpochStartConfig.GenesisEpoch ||
		record.Overlay.Path != cfg.ConfigurationPathsHolder.DRWA ||
		!reflect.DeepEqual(&record.Identity, cfg.GeneralConfig.GeneralSettings.DRWADeploymentIdentity) ||
		!slices.Equal(record.Programmes, cfg.GeneralConfig.GeneralSettings.DRWAInitialProgrammeInputs) {
		return errDRWAStartupRecord
	}
	if err := matchDRWAStartupNodes(cfg, record.Nodes); err != nil {
		return err
	}
	selected, err := selectDRWAStartupRole(record.Roles, cfg.FlagsConfig, record.ChainID, cfg.ConfigurationPathsHolder.MainConfig)
	if err != nil {
		return err
	}
	if original {
		for _, role := range record.Roles {
			if role.Provenance != (drwaStartupMember{}) {
				return errDRWAStartupRecord
			}
		}
	}
	if _, _, err = readDRWAStartupMember(selected.MainConfig); err != nil {
		return err
	}
	overlayPin, err := drwaStartupDigest(record.Overlay.SHA256)
	if err != nil || record.Overlay.Bytes <= 0 {
		return errDRWAStartupRecord
	}
	// The actual managed consumer reads and validates this overlay once. The
	// manifest pins the exact member outside the operator's mutable fields.
	minimum, params, err := readDRWAStartupMinimum(*record)
	if err != nil {
		return err
	}
	binary, err := readDRWAStartupReleaseBinary(record.Release)
	if err != nil {
		return err
	}
	if err = record.Limits.Validate(); err != nil {
		return err
	}
	history := selected.NativeHistory
	if history != (config.DRWANativeHistoryLimits{}) && (history.Bytes <= 0 || history.Entries <= 0 || record.recordDigest == ([32]byte{}) ||
		history.AckBytes < 0 || history.AckEntries < 0 || (history.AckBytes == 0) != (history.AckEntries == 0)) {
		return errDRWAStartupRecord
	}
	var proposed, predecessor *config.DRWAStartupConfiguration
	var provenancePin [32]byte
	var originalRole uint32
	var originalRoleBound bool
	// Real CLI inputs always carry the independently verified record digest.
	// A detached syntax fixture without it cannot grant any startup mode.
	if record.recordDigest != ([32]byte{}) {
		proposed, err = startupConfiguration(record, selected)
		if err != nil || !slices.Equal(proposed.Exclusions, cfg.GeneralConfig.HardforkRoundExclusions) {
			return errDRWAStartupRecord
		}
		if !original {
			provenancePin, originalRole, err = readDRWAPersistedProvenance(selected.Provenance)
			if err != nil {
				return err
			}
			originalRoleBound = true
			predecessor, err = predecessorConfiguration(cfg, record)
			if err != nil {
				return err
			}
		}
	}
	cfg.DRWAInitialProgrammeStartup = &config.DRWAInitialProgrammeStartup{
		OverlaySHA256: overlayPin, OverlayMaxBytes: record.Overlay.Bytes,
		Limits: record.Limits, Minimum: minimum, ReleaseBinary: binary,
		OriginalDatabasePath: selected.OriginalDatabasePath, Persisted: !original,
		RecordDigest: record.recordDigest, ReleaseWait: time.Duration(record.OriginalReleaseWaitMilliseconds) * time.Millisecond,
		ReleaseMaxBytes:       record.OriginalReleaseMaxBytes,
		SelectedConfiguration: proposed, PredecessorConfiguration: predecessor,
	}
	cfg.DRWAInitialProgrammeCompanion = config.DRWAInitialProgrammeCompanion{
		NativeHistory: history, PersistedProvenancePin: provenancePin,
		OriginalExecutingRole: originalRole, OriginalRoleBound: originalRoleBound,
	}
	cfg.FlagsConfig.DRWAStartupProfileParams = params
	return nil
}
