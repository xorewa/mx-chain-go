package processing

import (
	"bytes"

	"github.com/multiversx/mx-chain-core-go/core/check"
	"github.com/multiversx/mx-chain-core-go/data"
	"github.com/multiversx/mx-chain-go/process"
	"github.com/multiversx/mx-chain-go/process/drwa"
)

// The retained original role anchor is independent of the rootless genesis
// header that upstream uses during later-epoch bootstrap.
func (pcf *processComponentsFactory) newPersistedNativeAcceptedHistory(source *drwaFinalityEvidence,
	validator process.HeaderConstructionValidator) (*nativeAcceptedHistory, error) {
	startup := pcf.drwaInitialProgrammeStartup
	if startup == nil || pcf.drwaPersistedProvenancePin == ([32]byte{}) || !pcf.drwaOriginalRoleBound {
		return nil, errDRWAProvenanceMissing
	}
	identity := pcf.drwaInitialHistoryIdentity()
	if identity == nil {
		return nil, nil
	}

	coordinator := pcf.bootstrapComponents.ShardCoordinator()
	chain, ok := pcf.data.Blockchain().(nativeAcceptedHistoryChain)
	integrity := pcf.bootstrapComponents.HeaderIntegrityVerifier()
	nonce := pcf.coreData.Uint64ByteSliceConverter()
	if !ok || check.IfNil(chain) || check.IfNil(validator) || check.IfNil(integrity) || check.IfNil(nonce) {
		return nil, nil
	}
	// After a shuffle, the original role still binds field 4 of the capture.
	// The current shard selects its deterministic header from that record;
	// native bootstrap and the accepted header ancestry establish its chain.
	shard, chainID := coordinator.SelfId(), pcf.coreData.ChainID()
	placeholder := chain.GetGenesisHeader()
	if check.IfNil(placeholder) || len(placeholder.GetRootHash()) != 0 ||
		placeholder.GetShardID() != shard || placeholder.GetNonce() != pcf.genesisNonce ||
		placeholder.GetRound() != pcf.genesisRound || placeholder.GetEpoch() != identity.GenesisEpoch() {
		return nil, nil
	}
	unit := pcf.drwaIdentityOwner.currentUnit()
	anchor, err := unit.readOriginalGenerationProvenance(drwaOriginalGenerationExpectation{
		recordSHA256: pcf.drwaPersistedProvenancePin, originalConfig: startup.PredecessorConfiguration,
		originalDatabasePath: startup.OriginalDatabasePath, chainID: chainID,
		shardCount: coordinator.NumberOfShards(), shardID: shard,
		originalRole: pcf.drwaOriginalExecutingRole, originalRoleBound: true,
		genesisNonce: pcf.genesisNonce, genesisRound: pcf.genesisRound,
	}, source.marshaller, source.hasher)
	if err != nil {
		return nil, err
	}
	return &nativeAcceptedHistory{chain: chain, validator: validator, integrity: integrity, nonce: nonce,
		deployment: pcf.drwaInitialHistoryIdentity, shard: shard, chainID: []byte(chainID),
		genesis: anchor.raw, genesisHash: anchor.hash, genesisNonce: pcf.genesisNonce,
		maxBytes: startup.Limits.AggregateBytes, persisted: true}, nil
}

func (o *drwaIdentityLifecycle) currentUnit() *drwaIdentityUnit {
	o.mutex.Lock()
	defer o.mutex.Unlock()
	return o.unit
}

// verifyPersistedRegistryHistory authenticates the selected prefix. A newer
// head can reuse a verified prefix only if its ancestry contains that exact
// earlier head. The earlier proof covers carries in its own headers and
// writers through its last executed origin. Newer carries must still be
// matched to exact persisted writer results, including in the old head's
// previously unexecuted suffix.
func (e *drwaFinalityEvidence) verifyPersistedRegistryHistory(head data.HeaderHandler, hash []byte,
	settledResult data.BaseExecutionResultHandler, prefix *persistedRegistrySnapshot, writer persistedRegistryWriter) (bool, error) {
	h := e.history
	if h.deployment() == nil {
		return false, drwa.ErrFinalityImport
	}
	carried := make(map[string]data.BaseExecutionResultHandler)
	pendingBytes := 0
	hashSize := e.hasher.Size()
	writers := registryWriterBatch{writer: writer, limit: h.maxBytes}
	cursor := hash
	var child data.HeaderHandler
	foundResult, joinedPrefix := false, false
	for {
		remaining := h.maxBytes
		parent, err := e.canonicalStoredHeader(h, cursor, &remaining)
		if err != nil {
			return false, err
		}
		if child == nil {
			if parent.GetNonce() != head.GetNonce() {
				return false, drwa.ErrFinalityImport
			}
		} else if h.validator.IsHeaderConstructionValid(child, parent) != nil {
			return false, drwa.ErrFinalityImport
		}
		if bytes.Equal(cursor, h.genesisHash) {
			if !foundResult || len(carried) != 0 || h.deployment() == nil {
				return false, drwa.ErrFinalityImport
			}
			raw, err := e.marshaller.Marshal(parent)
			if err != nil || !bytes.Equal(raw, h.genesis) {
				return false, drwa.ErrFinalityImport
			}
			return false, writers.verify()
		}
		if parent.GetNonce() <= h.genesisNonce || !bytes.Equal(parent.GetChainID(), h.chainID) ||
			h.integrity.Verify(parent) != nil {
			return false, drwa.ErrFinalityImport
		}
		if prefix != nil && parent.GetNonce() == prefix.headNonce && bytes.Equal(cursor, prefix.headHash) {
			joinedPrefix = true
		}
		if joinedPrefix && parent.GetNonce() == prefix.resultNonce {
			if len(carried) != 0 || !bytes.Equal(cursor, prefix.resultHash) ||
				(!foundResult && (settledResult.GetHeaderNonce() != prefix.resultNonce ||
					!bytes.Equal(settledResult.GetHeaderHash(), prefix.resultHash) ||
					!bytes.Equal(settledResult.GetRootHash(), prefix.resultRoot))) {
				return false, drwa.ErrFinalityImport
			}
			return true, writers.verify()
		}
		if parent.IsHeaderV3() && parent.GetNonce() <= settledResult.GetHeaderNonce() {
			result := carried[string(cursor)]
			root, err := e.validateSelectedNativeOriginResult(h, parent, cursor, result)
			if err != nil {
				return false, err
			}
			raw, err := e.marshaller.Marshal(result)
			if err != nil || writers.add(parent.GetEpoch(), cursor, raw) != nil {
				return false, drwa.ErrFinalityImport
			}
			delete(carried, string(cursor))
			pendingBytes -= len(raw) + hashSize
			if parent.GetNonce() == settledResult.GetHeaderNonce() {
				if !bytes.Equal(root, settledResult.GetRootHash()) || !bytes.Equal(cursor, settledResult.GetHeaderHash()) {
					return false, drwa.ErrFinalityImport
				}
				foundResult = true
			}
		}
		if !joinedPrefix {
			if err := selectedHistoryCarriedResults(h, parent, carried, hashSize); err != nil {
				return false, err
			}
			// Bound live unmatched evidence; authenticated and consumed
			// writer bytes no longer occupy the budget.
			for _, result := range parent.GetExecutionResultsHandlers() {
				raw, err := e.marshaller.Marshal(result)
				if err != nil || len(raw) > h.maxBytes-pendingBytes-hashSize {
					return false, drwa.ErrFinalityImport
				}
				pendingBytes += len(raw) + hashSize
			}
		}
		child, cursor = parent, parent.GetPrevHash()
	}
}

type registryWriterBatch struct {
	writer  persistedRegistryWriter
	limit   int
	used    int
	epoch   uint32
	records map[string][]byte
}

func (b *registryWriterBatch) add(epoch uint32, hash, raw []byte) error {
	if len(raw) == 0 || len(raw) > b.limit-len(hash) {
		return drwa.ErrFinalityImport
	}
	size := len(hash) + len(raw)
	if b.epoch != epoch || size > b.limit-b.used {
		if err := b.verify(); err != nil {
			return err
		}
	}
	if b.records == nil {
		b.records = make(map[string][]byte)
	}
	b.epoch = epoch
	b.used += size
	b.records[string(hash)] = raw
	return nil
}

func (b *registryWriterBatch) verify() error {
	if len(b.records) == 0 {
		return nil
	}
	if b.writer.VerifyPersistedWriterBatch(b.epoch, b.records) != nil {
		return drwa.ErrFinalityImport
	}
	clear(b.records)
	b.used = 0
	return nil
}
