package processing

import (
	"bytes"
	"errors"

	"github.com/multiversx/mx-chain-core-go/core/check"
	"github.com/multiversx/mx-chain-core-go/data"
	"github.com/multiversx/mx-chain-core-go/marshal"
	"github.com/multiversx/mx-chain-go/process"
	"github.com/multiversx/mx-chain-go/process/drwa"
	"github.com/multiversx/mx-chain-go/storage/pruning"
	"github.com/multiversx/mx-chain-go/vm"
)

func persistedHistoryCause(err error) error {
	return vm.DRWAKeepClass(err, errors.Join(drwa.ErrFinalityImport, err))
}

// The retained original role anchor is independent of the rootless genesis
// header that upstream uses during later-epoch bootstrap. It serves every
// role of a persisted later-epoch start: an execution shard, and the
// metachain, including a node shuffled into it (a shard->meta soft restart).
// The anchor is the current role's genesis header of the sealed record; for
// the metachain the record decoder also binds it to the deployment
// identity's metachain genesis (decodeDRWAOriginalGeneration), the header a
// fresh metachain node anchors from its own chain. The genesis-epoch
// same-database restart (SP2-59) never reaches here: Create refuses it, and
// its chain genesis is not the rootless placeholder required below.
func (pcf *processComponentsFactory) newPersistedNativeAcceptedHistory(source *drwaFinalityEvidence,
	validator process.HeaderConstructionValidator) (*nativeAcceptedHistory, error) {
	startup := pcf.drwaInitialProgrammeStartup
	if startup == nil || pcf.drwaPersistedProvenancePin == ([32]byte{}) || !pcf.drwaOriginalRoleBound {
		return nil, errDRWAProvenanceMissing
	}
	identity, err := pcf.drwaInitialHistoryIdentityRead()
	if err != nil {
		// This node's own identity unit failed its read at construction:
		// startup aborts with the cause; a missing history is never
		// installed in its place (it would refuse each later use).
		return nil, err
	}
	if identity == nil {
		// Create opened this node's identity unit before construction; no
		// identity owner to read is this node's wiring: startup aborts.
		return nil, vm.DRWAConfigFault("persisted native accepted history: deployment identity owner", drwa.ErrDeploymentIdentity)
	}

	coordinator := pcf.bootstrapComponents.ShardCoordinator()
	chain, ok := pcf.data.Blockchain().(nativeAcceptedHistoryChain)
	integrity := pcf.bootstrapComponents.HeaderIntegrityVerifier()
	nonce := pcf.coreData.Uint64ByteSliceConverter()
	if !ok || check.IfNil(chain) || check.IfNil(validator) || check.IfNil(integrity) || check.IfNil(nonce) {
		return nil, vm.DRWAConfigFault("persisted native accepted history: chain, validator, integrity or nonce owner", drwa.ErrFinalityImport)
	}
	// After a shuffle, the original role still binds field 4 of the capture.
	// The current shard selects its deterministic header from that record;
	// native bootstrap and the accepted header ancestry establish its chain.
	shard, chainID := coordinator.SelfId(), pcf.coreData.ChainID()
	placeholder := chain.GetGenesisHeader()
	if check.IfNil(placeholder) || len(placeholder.GetRootHash()) != 0 ||
		placeholder.GetShardID() != shard || placeholder.GetNonce() != pcf.genesisNonce ||
		placeholder.GetRound() != pcf.genesisRound || placeholder.GetEpoch() != identity.GenesisEpoch() {
		// The placeholder is this node's own in-memory bootstrap header
		// (genesis/process createEmptyGenesisBlocks, from its own genesis
		// configuration); one that does not match its sealed identity is
		// this node's configuration: startup aborts, no history is nil.
		return nil, vm.DRWAConfigFault("persisted genesis placeholder", drwa.ErrFinalityImport)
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
	history := &nativeAcceptedHistory{chain: chain, validator: validator, integrity: integrity, nonce: nonce,
		deployment: pcf.drwaInitialHistoryIdentity, deploymentRead: pcf.drwaInitialHistoryIdentityRead, shard: shard, chainID: []byte(chainID),
		genesis: anchor.raw, genesisHash: anchor.hash, genesisNonce: pcf.genesisNonce,
		maxBytes: startup.Limits.AggregateBytes, persisted: true}
	// The owner's own genesis reads take the anchor, never the placeholder.
	anchored, err := persistedGenesisChain(history, chain, source.marshaller)
	if err != nil {
		return nil, err
	}
	history.chain = anchored
	return history, nil
}

// drwaPersistedGenesisChain is this node's native chain owner of a
// persisted later-epoch start, as the DRWA readers that take the accepted
// genesis from it see it: the persisted history owner itself
// (nativeAcceptedHistory.chain, e.g. the selected-meta replay's first-header
// check), the metachain INITIAL readers (ArgsFinalityImport
// MetaControlPriorChain) and the shard INITIAL readers (HolderPriorChain:
// the execution-parent reader and the own-shard local genesis). Every read
// is the live chain's except the genesis header and hash, which are the
// persisted history owner's anchored original genesis of this role: the
// bytes and hash a fresh node of this role holds as its chain genesis. The
// rootless upstream bootstrap genesis is never offered as a genesis root.
type drwaPersistedGenesisChain struct {
	nativeAcceptedHistoryChain
	genesis data.HeaderHandler
	hash    []byte
}

// GetGenesisHeader returns the anchored original genesis of this role.
func (c *drwaPersistedGenesisChain) GetGenesisHeader() data.HeaderHandler {
	return c.genesis.ShallowClone()
}

// GetGenesisHeaderHash returns the anchored original genesis hash.
func (c *drwaPersistedGenesisChain) GetGenesisHeaderHash() []byte {
	return bytes.Clone(c.hash)
}

// IsInterfaceNil returns true if there is no value under the interface.
func (c *drwaPersistedGenesisChain) IsInterfaceNil() bool {
	return c == nil
}

// persistedGenesisChain binds the live chain owner to the persisted history
// owner's anchor. The owner is this node's construction: its absence on a
// classified persisted start is wiring (startup aborts), and an anchor that
// no longer decodes as this role's header is this node's own record.
func persistedGenesisChain(h *nativeAcceptedHistory, live data.ChainHandler, marshaller marshal.Marshalizer) (*drwaPersistedGenesisChain, error) {
	native, ok := live.(nativeAcceptedHistoryChain)
	if h == nil || !h.persisted || !ok || check.IfNil(live) || check.IfNil(marshaller) {
		return nil, vm.DRWAConfigFault("persisted genesis owner", drwa.ErrFinalityImport)
	}
	genesis, err := process.UnmarshalHeader(h.shard, marshaller, h.genesis)
	if err != nil {
		return nil, vm.DRWALocalRecordFault("persisted genesis anchor", drwa.ErrFinalityImport, err)
	}
	// The anchor's own canonical bytes and role (the record decoder checked
	// both at construction; a later difference is this node's own record).
	canonical, err := marshaller.Marshal(genesis)
	if err != nil || !bytes.Equal(canonical, h.genesis) || genesis.GetShardID() != h.shard {
		return nil, vm.DRWALocalRecordFault("persisted genesis anchor role", drwa.ErrFinalityImport, err)
	}
	return &drwaPersistedGenesisChain{nativeAcceptedHistoryChain: native, genesis: genesis, hash: bytes.Clone(h.genesisHash)}, nil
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
		return false, h.deploymentFault()
	}
	carried := make(map[string]data.BaseExecutionResultHandler)
	pendingBytes := 0
	hashSize := e.hasher.Size()
	writers := registryWriterBatch{writer: writer, limit: h.nativeReadBytes()}
	cursor := hash
	var child data.HeaderHandler
	foundResult, joinedPrefix := false, false
	for {
		remaining := h.nativeReadBytes()
		parent, err := e.canonicalStoredHeader(h, cursor, &remaining, selectedHistoryRegistry)
		if err != nil {
			return false, err
		}
		if child == nil {
			if parent.GetNonce() != head.GetNonce() {
				return false, drwa.ErrFinalityImport
			}
		} else if err := h.validator.IsHeaderConstructionValid(child, parent); err != nil {
			return false, persistedHistoryCause(err)
		}
		if bytes.Equal(cursor, h.genesisHash) {
			if h.deployment() == nil {
				return false, h.deploymentFault()
			}
			if !foundResult || len(carried) != 0 {
				return false, drwa.ErrFinalityImport
			}
			raw, err := e.marshaller.Marshal(parent)
			if err != nil {
				return false, persistedHistoryCause(err)
			}
			if !bytes.Equal(raw, h.genesis) {
				return false, vm.DRWALocalRecordFault("persisted genesis anchor", drwa.ErrFinalityImport)
			}
			return false, writers.verify()
		}
		if parent.GetNonce() <= h.genesisNonce || !bytes.Equal(parent.GetChainID(), h.chainID) {
			return false, drwa.ErrFinalityImport
		}
		if err := h.integrity.Verify(parent); err != nil {
			return false, persistedHistoryCause(err)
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
			if err != nil {
				return false, persistedHistoryCause(err)
			}
			if err := writers.add(parent.GetEpoch(), cursor, raw); err != nil {
				return false, persistedHistoryCause(err)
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
				if err != nil {
					return false, persistedHistoryCause(err)
				}
				if len(raw) > h.nativeReadBytes()-pendingBytes-hashSize {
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
	if err := b.writer.VerifyPersistedWriterBatch(b.epoch, b.records); err != nil {
		if errors.Is(err, pruning.ErrDRWAWriterRecordMismatch) {
			// The committed writer record is not the expected result.
			return vm.DRWALocalRecordFault("persisted registry writer", drwa.ErrFinalityImport, err)
		}
		if registryHistoryNotHeld(err) {
			// No committed writer record: this node's storage does not hold it.
			return vm.DRWALocalRecordFault("persisted registry writer", drwa.ErrFinalityImport, errRegistryHistoryNotHeld, err)
		}
		return vm.DRWALocalRecordFault("persisted registry writer", drwa.ErrFinalityImport, registryStoreReadFault(err))
	}
	clear(b.records)
	b.used = 0
	return nil
}
