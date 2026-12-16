//go:build drwa_op02_qualification

package processing

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"reflect"
	"strings"

	"github.com/multiversx/mx-chain-core-go/core/check"
	nonceConverter "github.com/multiversx/mx-chain-core-go/data/typeConverters/uint64ByteSlice"
	"github.com/multiversx/mx-chain-core-go/hashing/blake2b"
	"github.com/multiversx/mx-chain-core-go/marshal"
	"github.com/multiversx/mx-chain-go/common"
	"github.com/multiversx/mx-chain-go/common/enablers"
	commonFactory "github.com/multiversx/mx-chain-go/common/factory"
	"github.com/multiversx/mx-chain-go/common/forking"
	"github.com/multiversx/mx-chain-go/config"
	"github.com/multiversx/mx-chain-go/dataRetriever"
	blockFactory "github.com/multiversx/mx-chain-go/factory/block"
	coreFactory "github.com/multiversx/mx-chain-go/factory/core"
	"github.com/multiversx/mx-chain-go/process"
	nativeBlock "github.com/multiversx/mx-chain-go/process/block"
	"github.com/multiversx/mx-chain-go/process/drwa"
	"github.com/multiversx/mx-chain-go/process/headerCheck"
)

type op02ColdFile struct {
	Path   string `json:"path"`
	SHA256 string `json:"sha256"`
	Bytes  int64  `json:"bytes"`
}

type op02ColdUnits struct {
	Headers   map[uint32]string `json:"headers"`
	Nonces    map[uint32]string `json:"header_nonce_index"`
	Results   map[uint32]string `json:"execution_results"`
	Retention map[uint32]string `json:"retention"`
	Meta      map[uint32]string `json:"meta_headers"`
	Proofs    map[uint32]string `json:"proofs"`
	Accounts  map[uint32]string `json:"user_accounts"`
}

type op02ColdMinimum struct {
	ProfileDigest      string                   `json:"profile_digest"`
	ReleaseDigest      string                   `json:"release_digest"`
	MaxEverTokens      uint64                   `json:"max_ever_tokens"`
	RegistryProofBytes uint64                   `json:"registry_proof_bytes"`
	ActionClasses      []config.DRWAActionClass `json:"action_classes"`
}

type op02ColdInput struct {
	Schema      string                  `json:"schema"`
	CopyRoot    string                  `json:"copy_root"`
	PackageRoot string                  `json:"package_root"`
	Files       map[string]op02ColdFile `json:"files"`
	Units       op02ColdUnits           `json:"units"`
	ChainID     string                  `json:"chain_id"`
	Shard       uint32                  `json:"shard"`
	Shards      uint32                  `json:"shards"`
	S           string                  `json:"s_hash"`
	FinalizedS  string                  `json:"finalized_s_hash"`
	BReg        string                  `json:"b_reg_hash"`
	Genesis     string                  `json:"shard_genesis_hash"`
	Limits      struct {
		MaxReadBytes  int  `json:"max_read_bytes"`
		RecordBytes   int  `json:"record_bytes"`
		TrieDepth     uint `json:"trie_depth"`
		IdentityBytes int  `json:"identity_bytes"`
		ChainIDBytes  int  `json:"chain_id_bytes"`
		HeaderBytes   int  `json:"header_bytes"`
	} `json:"limits"`
	StartupLimits config.DRWAInitialProgrammeLimits    `json:"startup_limits"`
	Minimum       op02ColdMinimum                      `json:"minimum"`
	Support       coreFactory.DRWAConfigurationSupport `json:"support"`
}

func op02ColdHex(raw string, size int) ([]byte, error) {
	if len(raw) != size*2 || strings.ToLower(raw) != raw {
		return nil, errOP02ColdCopy
	}
	decoded, err := hex.DecodeString(raw)
	if err != nil || len(decoded) != size {
		return nil, errOP02ColdCopy
	}
	return decoded, nil
}

func op02ColdPinnedPath(root string, member op02ColdFile) (string, error) {
	root = filepath.Clean(root)
	if !filepath.IsAbs(root) || member.Path == "" || filepath.IsAbs(member.Path) ||
		member.Bytes <= 0 || len(member.SHA256) != 64 {
		return "", errOP02ColdCopy
	}
	path := filepath.Join(root, member.Path)
	rel, err := filepath.Rel(root, path)
	if err != nil || rel == "." || rel == ".." || strings.HasPrefix(rel, ".."+string(os.PathSeparator)) {
		return "", errOP02ColdCopy
	}
	for current := path; ; current = filepath.Dir(current) {
		info, err := os.Lstat(current)
		if err != nil || info.Mode()&os.ModeSymlink != 0 {
			return "", errOP02ColdCopy
		}
		if current == path && (!info.Mode().IsRegular() || info.Size() != member.Bytes) {
			return "", errOP02ColdCopy
		}
		if current == root {
			break
		}
	}
	want, err := op02ColdHex(member.SHA256, 32)
	if err != nil {
		return "", err
	}
	file, err := os.Open(path)
	if err != nil {
		return "", errOP02ColdCopy
	}
	h := sha256.New()
	_, copyErr := io.Copy(h, file)
	closeErr := file.Close()
	if copyErr != nil || closeErr != nil || !bytes.Equal(h.Sum(nil), want) {
		return "", errOP02ColdCopy
	}
	return path, nil
}

func (in op02ColdInput) pinned(name string) (string, error) {
	member, ok := in.Files[name]
	if !ok {
		return "", errOP02ColdCopy
	}
	return op02ColdPinnedPath(in.PackageRoot, member)
}

func (in op02ColdInput) unitPaths(relative map[uint32]string) (map[uint32]string, error) {
	if len(relative) == 0 {
		return nil, errOP02ColdCopy
	}
	paths := make(map[uint32]string, len(relative))
	for epoch, name := range relative {
		if name == "" || filepath.IsAbs(name) {
			return nil, errOP02ColdCopy
		}
		paths[epoch] = filepath.Join(in.CopyRoot, name)
	}
	return paths, nil
}

func (in op02ColdInput) openUnit(relative map[uint32]string) (*op02ColdStorer, error) {
	paths, err := in.unitPaths(relative)
	if err != nil {
		return nil, err
	}
	return openOP02ColdStorer(in.CopyRoot, paths)
}

func (in op02ColdInput) minimum() (config.DRWAMinimumGenesis, error) {
	var minimum config.DRWAMinimumGenesis
	profile, err := op02ColdHex(in.Minimum.ProfileDigest, 32)
	if err != nil {
		return minimum, err
	}
	release, err := op02ColdHex(in.Minimum.ReleaseDigest, 32)
	if err != nil || in.Minimum.MaxEverTokens == 0 || in.Minimum.RegistryProofBytes == 0 {
		return minimum, errOP02ColdCopy
	}
	copy(minimum.ProfileDigest[:], profile)
	copy(minimum.ReleaseDigest[:], release)
	minimum.MaxEverTokens = in.Minimum.MaxEverTokens
	minimum.RegistryProofBytes = in.Minimum.RegistryProofBytes
	minimum.ActionClasses = append([]config.DRWAActionClass(nil), in.Minimum.ActionClasses...)
	return minimum, nil
}

func op02ColdDecodeInput(raw []byte) (op02ColdInput, error) {
	var in op02ColdInput
	decoder := json.NewDecoder(bytes.NewReader(raw))
	decoder.DisallowUnknownFields()
	if decoder.Decode(&in) != nil || decoder.Decode(new(any)) != io.EOF ||
		in.Schema != "drwa-op02-cold-v1" || !filepath.IsAbs(in.CopyRoot) ||
		!filepath.IsAbs(in.PackageRoot) || in.Shards == 0 || in.Shard >= in.Shards ||
		len(in.ChainID) == 0 || in.Limits.MaxReadBytes <= 0 ||
		in.Limits.RecordBytes <= 0 || in.Limits.TrieDepth == 0 ||
		in.Limits.IdentityBytes <= 0 || in.Limits.ChainIDBytes <= 0 || in.Limits.HeaderBytes <= 0 ||
		op02ColdRetentionCap(in.StartupLimits, in.Limits.MaxReadBytes, in.Limits.RecordBytes) <= 0 {
		return op02ColdInput{}, errOP02ColdCopy
	}
	if in.S != in.FinalizedS || in.S == in.BReg || in.S == in.Genesis {
		return op02ColdInput{}, errOP02ColdCopy
	}
	for _, value := range []string{in.S, in.BReg, in.Genesis} {
		if _, err := op02ColdHex(value, 32); err != nil {
			return op02ColdInput{}, err
		}
	}
	if _, err := in.minimum(); err != nil {
		return op02ColdInput{}, err
	}
	return in, nil
}

type op02ColdResult struct {
	Status                string   `json:"status"`
	InputSHA256           string   `json:"input_sha256"`
	S                     string   `json:"s_hash"`
	BReg                  string   `json:"b_reg_hash"`
	Parent                string   `json:"selected_parent_hash"`
	ParentRoot            string   `json:"selected_parent_root"`
	P                     string   `json:"selected_meta_predecessor"`
	ProfileDigest         string   `json:"active_profile_digest"`
	Domain                string   `json:"domain"`
	MetaGenesis           string   `json:"meta_genesis_hash"`
	ColdReopen            bool     `json:"cold_reopen_equal"`
	OriginalIndex         string   `json:"op01_original_index_sha256"`
	TrieProof             string   `json:"op01_trie_proof_sha256"`
	InitialProofRoot      string   `json:"initial_proof_root"`
	InitialProofChildRoot string   `json:"initial_proof_child_root"`
	InitialProofKey       string   `json:"initial_proof_physical_key"`
	InitialAccountProof   []string `json:"initial_account_proof"`
	InitialDataProof      []string `json:"initial_data_proof"`
}

// RunOP02ColdQualification is a build-tag-only command entry point. It does
// no node launch, network request, transaction, signing or database write.
// The copy must be made after the node stops; S's finalized hash is a pinned
// run input and remains subject to X68's separate finality/receipt proof.
func RunOP02ColdQualification(inputPath, inputSHA256 string, inputBytes int64) ([]byte, error) {
	if inputPath == "" || len(inputSHA256) != 64 || inputBytes <= 0 || inputBytes > 1<<20 {
		return nil, errOP02ColdCopy
	}
	info, err := os.Lstat(inputPath)
	if err != nil || !info.Mode().IsRegular() || info.Size() != inputBytes {
		return nil, errOP02ColdCopy
	}
	raw, err := os.ReadFile(inputPath)
	if err != nil || int64(len(raw)) != inputBytes {
		return nil, errOP02ColdCopy
	}
	digest := sha256.Sum256(raw)
	if hex.EncodeToString(digest[:]) != inputSHA256 {
		return nil, errOP02ColdCopy
	}
	in, err := op02ColdDecodeInput(raw)
	if err != nil {
		return nil, err
	}
	first, err := in.readOnce()
	if err != nil {
		return nil, fmt.Errorf("OP02 first cold read: %w", err)
	}
	second, err := in.readOnce()
	if err != nil || !op02ColdSameObservation(first, second) {
		return nil, errors.Join(errOP02ColdCopy, err)
	}
	// Pinned package members are rechecked after both reads to reject an
	// edited configuration or executable that changed during qualification.
	for name := range in.Files {
		if _, err = in.pinned(name); err != nil {
			return nil, err
		}
	}
	result := op02ColdResult{Status: "INITIAL_READBACK", InputSHA256: inputSHA256,
		S: hex.EncodeToString(first.S), BReg: hex.EncodeToString(first.BReg),
		Parent: hex.EncodeToString(first.Parent), ParentRoot: hex.EncodeToString(first.ParentRoot),
		P:             hex.EncodeToString(first.SelectedMetaPredecessor),
		ProfileDigest: hex.EncodeToString(first.ProfileDigest[:]),
		Domain:        hex.EncodeToString(first.Domain), MetaGenesis: hex.EncodeToString(first.MetaGenesis),
		ColdReopen:            true,
		OriginalIndex:         in.Files["op01_original_index"].SHA256,
		TrieProof:             in.Files["op01_trie_proof"].SHA256,
		InitialProofRoot:      hex.EncodeToString(first.ProofRoot),
		InitialProofChildRoot: hex.EncodeToString(first.ProofChildRoot),
		InitialProofKey:       hex.EncodeToString(first.ProofKey)}
	for _, node := range first.AccountProof {
		result.InitialAccountProof = append(result.InitialAccountProof, hex.EncodeToString(node))
	}
	for _, node := range first.DataProof {
		result.InitialDataProof = append(result.InitialDataProof, hex.EncodeToString(node))
	}
	return json.MarshalIndent(result, "", "  ")
}

func op02ColdSameObservation(first, second op02ColdObservation) bool {
	return reflect.DeepEqual(first, second)
}

func (in op02ColdInput) readOnce() (op02ColdObservation, error) {
	var none op02ColdObservation
	needed := []string{"main", "epochs", "rounds", "economics", "ratings", "overlay", "identity", "release_binary",
		"op01_original_index", "op01_trie_proof"}
	paths := make(map[string]string, len(needed))
	for _, name := range needed {
		path, err := in.pinned(name)
		if err != nil {
			return none, err
		}
		paths[name] = path
	}
	main, err := common.LoadMainConfig(paths["main"])
	if err != nil || main.GeneralSettings.ChainID != in.ChainID {
		return none, errOP02ColdCopy
	}
	epochs, err := coreFactory.LoadDRWAEpochConfig(paths["epochs"])
	if err != nil {
		return none, err
	}
	flags, err := enablers.NewEnableEpochsHandler(epochs.EnableEpochs, forking.NewGenericEpochNotifier())
	if err != nil {
		return none, err
	}
	pathsHolder := config.ConfigurationPathsHolder{MainConfig: paths["main"], Epoch: paths["epochs"],
		RoundActivation: paths["rounds"], Economics: paths["economics"], Ratings: paths["ratings"]}
	candidate, err := coreFactory.LoadDRWAConfigurationCandidate(pathsHolder, paths["overlay"], in.Support)
	if err != nil {
		return none, err
	}
	mar, hash := &marshal.GogoProtoMarshalizer{}, blake2b.NewBlake2b()
	identityRaw, err := os.ReadFile(paths["identity"])
	if err != nil {
		return none, errOP02ColdCopy
	}
	identityPin, err := op02ColdHex(in.Files["identity"].SHA256, 32)
	if err != nil {
		return none, err
	}
	identity, err := drwa.DecodeDeploymentIdentity(identityRaw, identityPin, []byte(in.ChainID), in.Shards,
		drwa.DeploymentIdentityBounds{Bytes: in.Limits.IdentityBytes,
			ChainIDBytes: in.Limits.ChainIDBytes, HeaderBytes: in.Limits.HeaderBytes}, mar, hash)
	if err != nil {
		return none, err
	}
	store := dataRetriever.NewChainStorer()
	defer store.CloseAll()
	units := []struct {
		unit dataRetriever.UnitType
		path map[uint32]string
	}{
		{dataRetriever.GetHeadersDataUnit(in.Shard), in.Units.Headers},
		{dataRetriever.GetHdrNonceHashDataUnit(in.Shard), in.Units.Nonces},
		{dataRetriever.ExecutionResultsUnit, in.Units.Results},
		{dataRetriever.DRWAFinalityEvidenceRetentionUnit, in.Units.Retention},
		{dataRetriever.MetaBlockUnit, in.Units.Meta},
		{dataRetriever.ProofsUnit, in.Units.Proofs},
	}
	for _, item := range units {
		unit, err := in.openUnit(item.path)
		if err != nil {
			return none, err
		}
		store.AddStorer(item.unit, unit)
	}
	retention, err := store.GetStorer(dataRetriever.DRWAFinalityEvidenceRetentionUnit)
	if err != nil || check.IfNil(retention) {
		return none, errOP02ColdCopy
	}
	s, _ := op02ColdHex(in.S, hash.Size())
	breg, _ := op02ColdHex(in.BReg, hash.Size())
	genesis, _ := op02ColdHex(in.Genesis, hash.Size())
	selection := op02ColdSelection{Shard: in.Shard, ChainID: []byte(in.ChainID),
		S: s, BReg: breg, Genesis: genesis, MaxReadBytes: in.Limits.MaxReadBytes}
	chosen, err := op02ColdSelectedHeaders(store, mar, hash, selection)
	if err != nil {
		return none, err
	}
	results, err := store.GetStorer(dataRetriever.ExecutionResultsUnit)
	if err != nil {
		return none, err
	}
	resultRaw, err := results.GetFromEpoch(chosen.ParentHash, chosen.Parent.GetEpoch())
	if err != nil || len(resultRaw) == 0 || len(resultRaw) > selection.MaxReadBytes {
		return none, errOP02ColdCopy
	}
	parentResult, err := process.UnmarshalShardExecutionResult(mar, resultRaw)
	if err != nil || parentResult == nil || !bytes.Equal(parentResult.GetHeaderHash(), chosen.ParentHash) ||
		len(parentResult.GetRootHash()) != hash.Size() {
		return none, errOP02ColdCopy
	}
	accountsUnit, err := in.openUnit(in.Units.Accounts)
	if err != nil {
		return none, err
	}
	converter, err := commonFactory.NewPubkeyConverter(main.AddressPubkeyConverter)
	if err != nil {
		_ = accountsUnit.Close()
		return none, err
	}
	accounts, closeAccounts, err := op02ColdAccounts(accountsUnit, parentResult.GetRootHash(), mar, hash,
		flags, converter, main)
	if err != nil {
		_ = accountsUnit.Close()
		return none, err
	}
	defer closeAccounts()
	versions, err := blockFactory.NewHeaderVersionHandler(
		append([]config.VersionByEpochs(nil), main.Versions.VersionsByEpochs...), main.Versions.DefaultVersion)
	if err != nil {
		return none, err
	}
	integrity, err := headerCheck.NewHeaderIntegrityVerifier([]byte(in.ChainID), versions)
	if err != nil {
		return none, err
	}
	validator, err := nativeBlock.NewHeaderValidator(nativeBlock.ArgsHeaderValidator{
		Hasher: hash, Marshalizer: mar, EnableEpochsHandler: flags})
	if err != nil {
		return none, err
	}
	exclusions, err := common.NewConfiguredRoundExclusionHandler(main)
	if err != nil {
		return none, err
	}
	minimum, err := in.minimum()
	if err != nil {
		return none, err
	}
	return op02ColdRead(op02ColdReadArgs{
		Native: op02ColdNativeArgs{Storage: store, Retention: retention,
			Selection: selection, Identity: identity, Marshaller: mar, Hasher: hash,
			Validator: validator, Integrity: integrity, Nonce: nonceConverter.NewBigEndianConverter(),
			RecordBytes:    in.Limits.RecordBytes,
			RetentionBytes: op02ColdRetentionCap(in.StartupLimits, in.Limits.MaxReadBytes, in.Limits.RecordBytes),
			LocalActive: func(epoch uint32, round uint64) (bool, error) {
				if !candidate.Enabled(epoch, round) {
					return false, nil
				}
				return true, candidate.CheckEnforcedBlock(epoch, round)
			}},
		Accounts: accounts, PubkeyConv: converter, Shards: in.Shards,
		Flags: flags, Minimum: minimum, TrieDepth: in.Limits.TrieDepth,
		Exclusions: exclusions, Activation: candidate.CheckEnforcedBlock,
		ReleaseCheck: func() bool {
			_, e := in.pinned("release_binary")
			return e == nil
		},
	})
}
