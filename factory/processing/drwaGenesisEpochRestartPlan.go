package processing

import (
	"bytes"
	"crypto/sha256"

	"github.com/multiversx/mx-chain-core-go/core"
	"github.com/multiversx/mx-chain-core-go/core/check"
	"github.com/multiversx/mx-chain-core-go/data"
	"github.com/multiversx/mx-chain-core-go/data/typeConverters"
	"github.com/multiversx/mx-chain-core-go/hashing"
	"github.com/multiversx/mx-chain-core-go/marshal"
	"github.com/multiversx/mx-chain-go/dataRetriever"
	"github.com/multiversx/mx-chain-go/process"
	"github.com/multiversx/mx-chain-go/vm"
)

// SP2-59 genesis-epoch same-database restart: load-only input (design stage).
//
// Upstream reruns the genesis process whenever the start epoch equals the
// genesis epoch (genesis/process/genesisBlockCreator.go mustDoGenesisProcess).
// A persisted DRWA restart has no initial inputs and must never provision
// them again, so a rerun cannot reproduce the original DRWA genesis. The
// design replaces the rerun, for a persisted DRWA restart only, by the exact
// original genesis header vector that the original factory recorded in its
// pinned V1 capture, bound to this node's own native header storage.
//
// Owner decision O19 = A (entry 293) keeps the genesis-epoch refusal in
// processComponentsFactory.Create until this design is independently
// validated. Nothing in production calls these functions; the refusal is
// unchanged and a test fails if a production caller appears.

// drwaGenesisEpochRestartPlan is the verified load-only genesis input: every
// original genesis header by shard, and this role's own header hash.
type drwaGenesisEpochRestartPlan struct {
	headers  map[uint32]data.HeaderHandler
	selfHash []byte
}

// drwaGenesisHeaderStore is the read-only part of the native storage service.
type drwaGenesisHeaderStore interface {
	Get(unitType dataRetriever.UnitType, key []byte) ([]byte, error)
}

// readOriginalGenesisVector returns every original genesis header from the
// independently pinned capture, after the complete provenance verification
// that the later-epoch persisted path already uses. In the genesis epoch no
// shuffle can have happened, so the current shard must be the original role.
func (u *drwaIdentityUnit) readOriginalGenesisVector(expected drwaOriginalGenerationExpectation,
	marshaller marshal.Marshalizer, hasher hashing.Hasher) (map[uint32]data.HeaderHandler, *drwaOriginalGenesisObservation, error) {
	if u == nil || u.owner == nil {
		return nil, nil, errDRWAProvenanceMissing
	}
	if expected.shardID != expected.originalRole {
		return nil, nil, errDRWAProvenanceMismatch
	}
	o := u.owner
	o.mutex.Lock()
	defer o.mutex.Unlock()
	self, err := u.verifyOriginalGenerationLocked(u.provenance, expected, nil, marshaller, hasher)
	if err != nil {
		return nil, nil, err
	}
	capture, err := u.provenance.openCapture()
	if err != nil {
		return nil, nil, drwaProvenanceReadError(drwaOriginalGenerationProvenanceKey, err)
	}
	defer capture.close()
	raw, err := readDRWAProvenanceValue(capture, drwaOriginalGenerationProvenanceKey, drwaOriginalGenerationMaxBytes())
	if err != nil {
		return nil, nil, err
	}
	// The same pinned bytes that the full verification above accepted.
	if sha256.Sum256(raw) != expected.recordSHA256 {
		return nil, nil, errDRWAProvenanceMismatch
	}
	headers, err := decodeDRWAOriginalGenesisVector(raw, expected.shardCount, marshaller)
	if err != nil {
		return nil, nil, err
	}
	own, err := marshaller.Marshal(headers[expected.shardID])
	if err != nil || !bytes.Equal(own, self.raw) {
		return nil, nil, errDRWAProvenanceMismatch
	}
	return headers, self, nil
}

// decodeDRWAOriginalGenesisVector walks the V1 framing that
// decodeDRWAOriginalGeneration has already verified for these exact bytes.
func decodeDRWAOriginalGenesisVector(raw []byte, shardCount uint32, marshaller marshal.Marshalizer) (map[uint32]data.HeaderHandler, error) {
	rest := raw
	for range drwaOriginalGenerationMetadataCount {
		var ok bool
		if _, rest, ok = takeDRWAProvenanceField(rest); !ok {
			return nil, errDRWAProvenanceTorn
		}
	}
	headers := make(map[uint32]data.HeaderHandler)
	for slot := uint32(0); slot <= shardCount; slot++ {
		headerRaw, next, ok := takeDRWAProvenanceField(rest)
		if !ok {
			return nil, errDRWAProvenanceTorn
		}
		rest = next
		shard := slot
		if slot == shardCount {
			shard = core.MetachainShardId
		}
		header, err := process.UnmarshalHeader(shard, marshaller, headerRaw)
		if err != nil || header.GetShardID() != shard {
			return nil, errDRWAProvenanceTorn
		}
		canonical, err := marshaller.Marshal(header)
		if err != nil || !bytes.Equal(canonical, headerRaw) {
			return nil, errDRWAProvenanceTorn
		}
		headers[shard] = header
	}
	if len(rest) != 0 {
		return nil, errDRWAProvenanceTorn
	}
	return headers, nil
}

// newDRWAGenesisEpochRestartPlan binds the captured own-role header to this
// node's retained native header and nonce slot, exactly as the original
// factory checked them before writing the capture. It only reads storage.
func newDRWAGenesisEpochRestartPlan(headers map[uint32]data.HeaderHandler, self *drwaOriginalGenesisObservation,
	selfShard uint32, store drwaGenesisHeaderStore, nonces typeConverters.Uint64ByteSliceConverter,
	hasher hashing.Hasher) (*drwaGenesisEpochRestartPlan, error) {
	if self == nil || store == nil || check.IfNil(nonces) || check.IfNil(hasher) {
		return nil, errDRWAProvenanceMissing
	}
	own, ok := headers[selfShard]
	if !ok || check.IfNil(own) || !bytes.Equal(hasher.Compute(string(self.raw)), self.hash) {
		return nil, errDRWAProvenanceMismatch
	}
	stored, err := store.Get(dataRetriever.GetHeadersDataUnit(selfShard), self.hash)
	if err != nil {
		return nil, vm.DRWALocalRecordFault("genesis-epoch original header read", errDRWAProvenanceMismatch, err)
	}
	if !bytes.Equal(stored, self.raw) {
		return nil, errDRWAProvenanceMismatch
	}
	slot, err := store.Get(dataRetriever.GetHdrNonceHashDataUnit(selfShard), nonces.ToByteSlice(own.GetNonce()))
	if err != nil {
		return nil, vm.DRWALocalRecordFault("genesis-epoch original nonce slot read", errDRWAProvenanceMismatch, err)
	}
	if !bytes.Equal(slot, self.hash) {
		return nil, errDRWAProvenanceMismatch
	}
	return &drwaGenesisEpochRestartPlan{headers: headers, selfHash: bytes.Clone(self.hash)}, nil
}
