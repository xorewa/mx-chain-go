package processing

import (
	"bytes"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"os"

	"github.com/multiversx/mx-chain-core-go/core"
	"github.com/multiversx/mx-chain-core-go/core/check"
	"github.com/multiversx/mx-chain-core-go/hashing"
	"github.com/multiversx/mx-chain-core-go/marshal"
	"github.com/multiversx/mx-chain-go/config"
	"github.com/multiversx/mx-chain-go/process"
	"github.com/multiversx/mx-chain-go/process/drwa"
	"github.com/multiversx/mx-chain-go/vm"
	"github.com/syndtr/goleveldb/leveldb/opt"
)

// The acquisition proposal uses this V1 key and native Batch tag. The
// capture file contains the unchanged canonical V1 Batch bytes.
const (
	drwaOriginalGenerationProvenanceKey = "DRWA_ORIGINAL_GENERATION_PROVENANCE_V1"
	drwaOriginalGenerationMetadataCount = 7
)

var (
	errDRWAProvenanceMissing    = fmt.Errorf("%w: original-generation provenance input missing", drwa.ErrDeploymentIdentity)
	errDRWAProvenanceTorn       = fmt.Errorf("%w: original-generation provenance incomplete or malformed", drwa.ErrDeploymentIdentity)
	errDRWAProvenanceMismatch   = fmt.Errorf("%w: original-generation provenance mismatch", drwa.ErrDeploymentIdentity)
	errDRWAProvenanceOversize   = fmt.Errorf("%w: original-generation provenance input oversize", drwa.ErrDeploymentIdentity)
	errDRWAProvenanceReadFailed = fmt.Errorf("%w: original-generation provenance store read failed", drwa.ErrDeploymentIdentity)
)

// The caller must source the pin independently of the identity DB and supply
// the original sealed configuration and the expected native role and genesis
// coordinates. This slice does not install a supplier or authenticate one.
type drwaOriginalGenerationExpectation struct {
	recordSHA256         [sha256.Size]byte
	originalConfig       *config.DRWAStartupConfiguration
	originalDatabasePath string
	chainID              string
	shardCount, shardID  uint32
	originalRole         uint32
	originalRoleBound    bool
	genesisNonce         uint64
	genesisRound         uint64
}

// An observation of the pinned record's executing role. It confers no
// admission, native selected history, or evidence of completed execution.
type drwaOriginalGenesisObservation struct {
	raw, hash, root []byte
}

// Match the writer's existing single synchronous LevelDB journal entry limit.
func drwaOriginalGenerationMaxBytes() int {
	return opt.DefaultWriteBuffer - len(drwaOriginalGenerationProvenanceKey) - 8
}

// Read using the existing owner so Close cannot interleave with comparisons
// of the record and its two companions. This method is deliberately outside
// startup and neither changes the identity lifecycle nor opens a database.
func (u *drwaIdentityUnit) readOriginalGenerationProvenance(expected drwaOriginalGenerationExpectation,
	marshaller marshal.Marshalizer, hasher hashing.Hasher) (*drwaOriginalGenesisObservation, error) {
	if u == nil || u.owner == nil {
		return nil, errDRWAProvenanceMissing
	}
	o := u.owner
	o.mutex.Lock()
	defer o.mutex.Unlock()
	return u.verifyOriginalGenerationLocked(u.provenance, expected, nil, marshaller, hasher)
}

// exactRecord is used only for write readback. Recovery callers supply an
// independent pin through readOriginalGenerationProvenance.
func (u *drwaIdentityUnit) verifyOriginalGenerationLocked(directory drwaProvenanceCaptureOpener,
	expected drwaOriginalGenerationExpectation, exactRecord []byte, marshaller marshal.Marshalizer,
	hasher hashing.Hasher) (*drwaOriginalGenesisObservation, error) {
	if expected.recordSHA256 == ([sha256.Size]byte{}) {
		return nil, errDRWAProvenanceMissing
	}
	if !validStartupConfiguration(expected.originalConfig) || !expected.originalConfig.ReleaseBinary.Present() ||
		expected.chainID == "" || expected.shardCount == 0 || expected.shardCount == core.MetachainShardId ||
		(expected.shardID >= expected.shardCount && expected.shardID != core.MetachainShardId) ||
		!expected.originalRoleBound ||
		(expected.originalRole >= expected.shardCount && expected.originalRole != core.MetachainShardId) ||
		check.IfNil(marshaller) || check.IfNil(hasher) || hasher.Size() <= 0 {
		return nil, errDRWAProvenanceMismatch
	}
	o := u.owner
	if o.failure != nil {
		return nil, errors.Join(errDRWAProvenanceMissing, o.failure)
	}
	if o.unit != u || u.closed || u.db == nil || u.identity == nil || directory == nil {
		return nil, errDRWAProvenanceMissing
	}
	identityRaw := u.identity.Raw()
	commitment := startupCommitment(expected.originalConfig, identityRaw, expected.originalDatabasePath)
	if commitment == nil || !bytes.Equal(commitment, u.admittedStartupCommitment) {
		return nil, errDRWAProvenanceMismatch
	}

	capture, err := directory.openCapture()
	if err != nil {
		return nil, drwaProvenanceReadError(drwaOriginalGenerationProvenanceKey, err)
	}
	defer capture.close()
	raw, err := readDRWAProvenanceValue(capture, drwaOriginalGenerationProvenanceKey, drwaOriginalGenerationMaxBytes())
	if err != nil {
		return nil, err
	}
	if exactRecord != nil && !bytes.Equal(exactRecord, raw) {
		return nil, errDRWAProvenanceMismatch
	}
	for _, companion := range []struct {
		key      string
		expected []byte
		maxBytes int
	}{
		{drwa.DeploymentIdentityRecord, identityRaw, opt.DefaultWriteBuffer - len(drwa.DeploymentIdentityRecord) - 8},
		{drwaStartupCommitmentKey, commitment, len(commitment)},
	} {
		stored, readErr := readDRWAProvenanceValue(capture, companion.key, companion.maxBytes)
		if errors.Is(readErr, errDRWAProvenanceMissing) {
			return nil, vm.DRWALocalRecordFault("torn original-generation companion", errDRWAProvenanceTorn, os.ErrNotExist)
		}
		if readErr != nil {
			return nil, readErr
		}
		if len(stored) < len(companion.expected) && bytes.HasPrefix(companion.expected, stored) {
			return nil, errDRWAProvenanceTorn
		}
		if !bytes.Equal(stored, companion.expected) {
			return nil, errDRWAProvenanceMismatch
		}
	}
	observation, err := decodeDRWAOriginalGeneration(raw, expected, u.identity, identityRaw, commitment, marshaller, hasher)
	if err != nil {
		return nil, err
	}
	if err = capture.verifyBinding(); err != nil {
		return nil, drwaProvenanceReadError(drwaOriginalGenerationProvenanceKey, err)
	}
	return observation, nil
}

type drwaProvenanceCaptureOpener interface {
	openCapture() (drwaProvenanceCapture, error)
}

type drwaProvenanceDirectory interface {
	drwaProvenanceCaptureOpener
	close() error
}

type drwaProvenanceCapture interface {
	drwaProvenanceStore
	verifyBinding() error
	close() error
}

type drwaProvenanceStore interface {
	readBounded(key string, maxBytes int) ([]byte, error)
}

func drwaProvenanceReadError(key string, err error) error {
	if errors.Is(err, errDRWAProvenanceOversize) || errors.Is(err, errDRWAProvenanceTorn) ||
		errors.Is(err, errDRWAProvenanceReadFailed) {
		return err
	}
	if errors.Is(err, os.ErrNotExist) {
		return vm.DRWALocalRecordFault("original-generation provenance", errDRWAProvenanceMissing, err)
	}
	return fmt.Errorf("%w for %s: %w", errDRWAProvenanceReadFailed, key, err)
}

func readDRWAProvenanceValue(store drwaProvenanceStore, key string, maxBytes int) ([]byte, error) {
	raw, err := store.readBounded(key, maxBytes)
	if err != nil {
		return nil, drwaProvenanceReadError(key, err)
	}
	if len(raw) > maxBytes {
		return nil, errDRWAProvenanceOversize
	}
	if len(raw) == 0 {
		return nil, errDRWAProvenanceTorn
	}
	return raw, nil
}

func readDRWAProvenanceFile(file interface {
	Stat() (os.FileInfo, error)
	ReadAt([]byte, int64) (int, error)
}, entry os.FileInfo, maxBytes int) ([]byte, error) {
	opened, err := file.Stat()
	if err != nil {
		return nil, err
	}
	if !opened.Mode().IsRegular() || !os.SameFile(entry, opened) {
		return nil, errDRWAProvenanceTorn
	}
	size := opened.Size()
	if size > int64(maxBytes) {
		return nil, errDRWAProvenanceOversize
	}
	if size == 0 || size != entry.Size() {
		return nil, errDRWAProvenanceTorn
	}
	// ReadAt can fill only the checked length, even if a concurrent writer
	// grows the file. Compare descriptor metadata again before returning.
	raw := make([]byte, int(size))
	if _, err = file.ReadAt(raw, 0); err != nil {
		if errors.Is(err, io.EOF) {
			return nil, vm.DRWALocalRecordFault("torn original-generation descriptor", errDRWAProvenanceTorn, err)
		}
		return nil, err
	}
	after, err := file.Stat()
	if err != nil {
		return nil, err
	}
	if after.Size() > int64(maxBytes) {
		return nil, errDRWAProvenanceOversize
	}
	if after.Size() != size || !after.ModTime().Equal(opened.ModTime()) {
		return nil, errDRWAProvenanceTorn
	}
	return raw, nil
}

// Consume one canonical, nonempty Batch.Data field without allocating from
// the on-disk length. The writer emits only field 1 with wire type 2.
func takeDRWAProvenanceField(raw []byte) (field, rest []byte, ok bool) {
	if len(raw) < 3 || raw[0] != 0x0a {
		return nil, nil, false
	}
	length, width := binary.Uvarint(raw[1:])
	if width <= 0 || length == 0 || length > uint64(len(raw)-1-width) {
		return nil, nil, false
	}
	var shortest [binary.MaxVarintLen64]byte
	if binary.PutUvarint(shortest[:], length) != width {
		return nil, nil, false
	}
	end := 1 + width + int(length)
	return raw[1+width : end], raw[end:], true
}

func decodeDRWAOriginalGeneration(raw []byte, expected drwaOriginalGenerationExpectation, identity *drwa.DeploymentIdentity,
	identityRaw, commitment []byte, marshaller marshal.Marshalizer, hasher hashing.Hasher) (*drwaOriginalGenesisObservation, error) {
	var fields [drwaOriginalGenerationMetadataCount][]byte
	rest := raw
	for slot := range fields {
		var ok bool
		fields[slot], rest, ok = takeDRWAProvenanceField(rest)
		if !ok {
			return nil, errDRWAProvenanceTorn
		}
	}
	tag, retainedIdentity, retainedCommitment := fields[0], fields[1], fields[2]
	count, role, image, imageBytes := fields[3], fields[4], fields[5], fields[6]
	if len(count) != 4 || len(role) != 4 || len(image) != sha256.Size || len(imageBytes) != 8 ||
		len(retainedCommitment) != len(commitment) {
		return nil, errDRWAProvenanceTorn
	}
	release := expected.originalConfig.ReleaseBinary
	if string(tag) != drwaOriginalGenerationProvenanceKey || !bytes.Equal(retainedIdentity, identityRaw) ||
		!bytes.Equal(retainedCommitment, commitment) || binary.BigEndian.Uint32(count) != expected.shardCount ||
		binary.BigEndian.Uint32(role) != expected.originalRole || !bytes.Equal(image, release.Digest[:]) ||
		binary.BigEndian.Uint64(imageBytes) != uint64(release.Bytes) {
		return nil, errDRWAProvenanceMismatch
	}

	// The expected topology requires one nonempty field per shard, then meta.
	// Never allocate a vector of headers from the declared shard count.
	headerCount := uint64(expected.shardCount) + 1
	if headerCount > uint64(len(rest)/3) {
		return nil, errDRWAProvenanceTorn
	}
	pinMatches := sha256.Sum256(raw) == expected.recordSHA256
	var selected drwaOriginalGenesisObservation
	for slot := range uint32(headerCount) {
		headerRaw, next, ok := takeDRWAProvenanceField(rest)
		if !ok {
			return nil, errDRWAProvenanceTorn
		}
		rest = next
		// Still check framing on a pin mismatch so an interrupted write has
		// its own refusal. Only unmarshal native headers for a matching pin.
		if !pinMatches {
			continue
		}
		shard := slot
		if shard == expected.shardCount {
			shard = core.MetachainShardId
		}
		header, err := process.UnmarshalHeader(shard, marshaller, headerRaw)
		if err != nil {
			return nil, errDRWAProvenanceTorn
		}
		canonical, err := marshaller.Marshal(header)
		if err != nil || !bytes.Equal(canonical, headerRaw) {
			return nil, errDRWAProvenanceTorn
		}
		root := header.GetRootHash()
		if header.GetShardID() != shard || header.GetEpoch() != identity.GenesisEpoch() ||
			header.GetNonce() != expected.genesisNonce || header.GetRound() != expected.genesisRound ||
			string(header.GetChainID()) != expected.chainID || len(root) != hasher.Size() {
			return nil, errDRWAProvenanceMismatch
		}
		if shard == expected.shardID || shard == core.MetachainShardId {
			hash := hasher.Compute(string(headerRaw))
			if len(hash) != hasher.Size() || (shard == core.MetachainShardId &&
				(!bytes.Equal(headerRaw, identity.Header()) || !bytes.Equal(hash, identity.GenesisHash()))) {
				return nil, errDRWAProvenanceMismatch
			}
			if shard == expected.shardID {
				selected = drwaOriginalGenesisObservation{raw: bytes.Clone(headerRaw), hash: bytes.Clone(hash), root: bytes.Clone(root)}
			}
		}
	}
	if len(rest) != 0 {
		return nil, errDRWAProvenanceTorn
	}
	if !pinMatches {
		return nil, errDRWAProvenanceMismatch
	}
	return &selected, nil
}
