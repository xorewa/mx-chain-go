package processing

import (
	"bytes"
	"errors"
	"reflect"

	"github.com/multiversx/mx-chain-core-go/core"
	"github.com/multiversx/mx-chain-core-go/core/check"
	"github.com/multiversx/mx-chain-core-go/data"
	"github.com/multiversx/mx-chain-core-go/data/block"
	"github.com/multiversx/mx-chain-go/process"
	"github.com/multiversx/mx-chain-go/process/drwa"
	"github.com/multiversx/mx-chain-go/storage"
	"github.com/multiversx/mx-chain-go/vm"
)

type selectedMetaBlock struct {
	header data.ShardHeaderHandler
	hash   []byte
}

// NativeSelectedMetaPredecessor is the shard INITIAL plane's entry of the
// replay (process/drwa verifyNativeInitialPlane), which propagates the class
// of every return (keepNodeLocalFault): each is classed at its source here
// and in drwaSelectedMeta{Resume,Context,Checkpoint}.go.
func (e *drwaFinalityEvidence) NativeSelectedMetaPredecessor(binding drwa.NativeInitialPlaneBinding) ([]byte, error) {
	if e == nil || check.IfNil(e.hasher) {
		return nil, selectedMetaConfig("replay owner")
	}
	identity, err := e.initialNativeBindingDigest(binding)
	if err != nil {
		// json.Marshal of this node's own binding value.
		return nil, selectedMetaConfig("binding digest", err)
	}
	e.initialCompositeMu.Lock()
	cached := e.initialCompositeActive && bytes.Equal(e.initialCompositeBinding, identity) &&
		len(e.initialCompositeMetaHash) == e.hasher.Size()
	prior := bytes.Clone(e.initialCompositeMetaHash)
	e.initialCompositeMu.Unlock()
	if cached {
		// The cached predecessor rechecks this node's native owners.
		if e.history == nil {
			return nil, selectedMetaConfig("replay owner")
		}
		if err := e.selectedMetaAcceptedGenesis(e.history, binding); err != nil {
			return nil, err
		}
		if _, _, err := e.readSelectedNativeHistoryParent(e.history, binding, selectedHistoryHolder); err != nil {
			return nil, err
		}
		return prior, nil
	}
	hash, _, err := e.selectedMetaPredecessor(binding)
	if err == nil {
		e.initialCompositeMu.Lock()
		if e.initialCompositeActive {
			e.initialCompositeMetaHash = bytes.Clone(hash)
		}
		e.initialCompositeMu.Unlock()
	}
	return hash, err
}

var _ drwa.NativeSelectedMetaPredecessorSource = (*drwaFinalityEvidence)(nil)

// selectedMetaBinding binds replay to the original selected execution owner.
// The live cross-notarized tracker is deliberately not an input.
func (e *drwaFinalityEvidence) selectedMetaBinding(executing []byte) (drwa.NativeInitialPlaneBinding, error) {
	var none drwa.NativeInitialPlaneBinding
	if e == nil || e.history == nil {
		return none, e.nativeHistoryUnbound("selected-meta binding")
	}
	if e.history.shard == core.MetachainShardId || len(executing) != e.hasher.Size() {
		return none, drwa.ErrFinalityImport
	}
	prior, selected, root := e.history.chain.GetLastExecutedBlockHeaderAndInfo()
	identity := e.history.deployment()
	if identity == nil {
		return none, e.history.deploymentFault()
	}
	if check.IfNil(prior) || len(selected) != e.hasher.Size() ||
		len(root) != e.hasher.Size() {
		return none, drwa.ErrFinalityImport
	}
	genesis := &block.MetaBlock{}
	if e.marshaller.Unmarshal(genesis, identity.Header()) != nil {
		return none, drwa.ErrFinalityImport
	}
	return drwa.NativeInitialPlaneBinding{Shard: e.history.shard, Executing: bytes.Clone(executing),
		Predecessor: bytes.Clone(selected), Root: bytes.Clone(root), Domain: identity.Domain(),
		GenesisHash: identity.GenesisHash(), GenesisRoot: bytes.Clone(genesis.GetRootHash())}, nil
}

// selectedMetaPredecessor replays the selected shard chain from its accepted
// metachain genesis. The existing selected-history reader authenticates the
// shard headers and exact committed results within AggregateBytes. Every
// referenced meta header and completion item consumes the remaining budget.
// Histories larger than one read continue through the metered replay cursor.
func (e *drwaFinalityEvidence) selectedMetaPredecessor(binding drwa.NativeInitialPlaneBinding) ([]byte, uint64, error) {
	if e == nil || e.selectedMeta == nil || e.selectedMeta.retention == nil {
		return nil, 0, selectedMetaConfig("replay owner")
	}
	e.selectedMetaReplayMu.Lock()
	activeReplay := e.selectedMetaReplay != nil
	needsResume := e.selectedMetaNeedsResume
	if activeReplay && !bytes.Equal(e.selectedMetaReplay.Target, binding.Predecessor) {
		e.selectedMetaReplay = nil
		e.selectedMetaNeedsResume = false
		activeReplay = false
		e.selectedMeta.retention.mut.Lock()
		removeErr := e.selectedMeta.retention.store.Remove([]byte(selectedMetaReplayKey))
		e.selectedMeta.retention.mut.Unlock()
		if removeErr != nil && !errors.Is(removeErr, storage.ErrKeyNotFound) {
			e.selectedMetaReplayMu.Unlock()
			return nil, 0, selectedMetaLocalRecord("replay cursor removal", removeErr)
		}
		e.selectedMetaReplayMu.Unlock()
		if !e.hasSelectedMetaCheckpoint() {
			// This node discarded its own in-progress replay of another
			// target and holds no checkpoint to extend (N-2 follow-up
			// ruling: not pending; this node's record, never public).
			return nil, 0, selectedMetaLocalRecord("replay discarded for another target")
		}
		// The new target extends forward from this node's checkpoint.
		needsResume = true
	} else {
		e.selectedMetaReplayMu.Unlock()
	}
	if activeReplay {
		return e.resumeSelectedMetaPredecessor(binding)
	}
	if needsResume {
		return e.resumeSelectedMetaPredecessor(binding)
	}
	e.selectedMeta.retention.mut.Lock()
	saved, loadErr := e.loadReplayCursor()
	e.selectedMeta.retention.mut.Unlock()
	if loadErr != nil {
		return nil, 0, loadErr
	}
	if saved != nil && !bytes.Equal(saved.Target, binding.Predecessor) {
		e.selectedMeta.retention.mut.Lock()
		removeErr := e.selectedMeta.retention.store.Remove([]byte(selectedMetaReplayKey))
		e.selectedMeta.retention.mut.Unlock()
		if removeErr != nil {
			return nil, 0, selectedMetaLocalRecord("replay cursor removal", removeErr)
		}
		e.selectedMetaReplayMu.Lock()
		e.selectedMetaNeedsResume = false
		e.selectedMetaReplayMu.Unlock()
		if !e.hasSelectedMetaCheckpoint() {
			return nil, 0, selectedMetaLocalRecord("saved replay discarded for another target")
		}
		saved = nil // the new target extends this node's checkpoint below
	}
	if saved != nil || e.hasSelectedMetaCheckpoint() {
		return e.resumeSelectedMetaPredecessor(binding)
	}
	hash, nonce, err := e.selectedMetaPredecessorOneRead(binding)
	if err == nil {
		return hash, nonce, nil
	}
	e.selectedMetaReplayMu.Lock()
	e.selectedMetaNeedsResume = true
	e.selectedMetaReplayMu.Unlock()
	// The history does not fit one read on this node; the next attempt
	// continues through the resumable replay, which classifies any genuine
	// fault itself. Pending: node-local, retried, never latched.
	e.logSelectedMetaPending(binding, nil)
	return nil, 0, drwa.NativeWorkPending(drwa.ErrInitialHistoryIncomplete)
}

// logSelectedMetaPending is one line per attempt that this node must retry
// because its selected-meta replay has not reached the selected predecessor.
func (e *drwaFinalityEvidence) logSelectedMetaPending(binding drwa.NativeInitialPlaneBinding, cursor *selectedMetaReplayCursor) {
	var nonce, reached uint64
	if e.history != nil && e.history.chain != nil {
		if prior, _, _ := e.history.chain.GetLastExecutedBlockHeaderAndInfo(); !check.IfNil(prior) {
			nonce = prior.GetNonce() + 1
		}
	}
	if cursor != nil {
		reached = cursor.ShardNonce
	}
	log.Warn("DRWA selected-meta replay pending on this node, the block is retried",
		"nonce", nonce, "target", binding.Predecessor, "cursor shard nonce", reached)
}

func (e *drwaFinalityEvidence) selectedMetaPredecessorOneRead(binding drwa.NativeInitialPlaneBinding) ([]byte, uint64, error) {
	// Its caller (selectedMetaPredecessor) retries every failure through the
	// resumable replay, which classifies it again; the classes below are the
	// same as the resumable replay's, with this read's budget being the
	// protocol AggregateBytes (h.maxBytes) less this node's context snapshot.
	if e == nil || e.history == nil || e.selectedMeta == nil {
		return nil, 0, selectedMetaConfig("replay owner")
	}
	if binding.Shard != e.history.shard {
		return nil, 0, selectedMetaConfig("replay shard")
	}
	var backwards []selectedMetaBlock
	remaining := 0
	_, err := e.walkSelectedNativeHistory(binding, nil, nil, func(header data.HeaderHandler) error {
		shard, ok := header.(data.ShardHeaderHandler)
		if !ok || check.IfNil(shard) {
			return drwa.ErrFinalityImport
		}
		hash, hashErr := core.CalculateHash(e.marshaller, e.hasher, header)
		if hashErr != nil {
			return drwa.ErrFinalityImport
		}
		backwards = append(backwards, selectedMetaBlock{header: shard, hash: hash})
		return nil
	}, &remaining)
	if err != nil {
		return nil, 0, err
	}
	identity := e.history.deployment()
	if identity == nil || len(identity.GenesisHash()) != e.hasher.Size() {
		return nil, 0, selectedMetaConfig("deployment identity")
	}
	if remaining <= len(identity.Header())+e.hasher.Size() {
		// The authenticated history and the genesis record exceed the
		// protocol AggregateBytes: deterministic.
		return nil, 0, drwa.ErrFinalityImport
	}
	meta, err := process.UnmarshalMetaHeader(e.marshaller, identity.Header())
	if err != nil || check.IfNil(meta) || meta.GetShardID() != core.MetachainShardId ||
		!bytes.Equal(e.hasher.Compute(string(identity.Header())), identity.GenesisHash()) {
		return nil, 0, selectedMetaConfig("deployment identity genesis", err)
	}
	remaining -= len(identity.Header()) + e.hasher.Size()
	records, recordBytes, err := e.selectedMeta.snapshot()
	if err != nil {
		return nil, 0, err
	}
	if recordBytes >= remaining {
		// This node's own context records consume the rest of the read.
		return nil, 0, selectedMetaConfig("one-read budget")
	}
	remaining -= recordBytes
	recordByBlock := make(map[string]selectedMetaContextRecord, len(records))
	for _, record := range records {
		if !e.selectedMeta.valid(record) || recordByBlock[string(record.Block)].Block != nil {
			return nil, 0, selectedMetaLocalRecord("context record")
		}
		recordByBlock[string(record.Block)] = record
	}
	metaHash := bytes.Clone(identity.GenesisHash())
	completed := make(map[string]map[string]bool)
	for i := len(backwards) - 1; i >= 0; i-- {
		item := backwards[i]
		preHash, preNonce := bytes.Clone(metaHash), meta.GetNonce()
		included := make(map[string]data.MiniBlockHeaderHandler)
		for _, mb := range item.header.GetMiniBlockHeaderHandlers() {
			if mb == nil || (reflect.ValueOf(mb).Kind() == reflect.Ptr && reflect.ValueOf(mb).IsNil()) ||
				len(mb.GetHash()) != e.hasher.Size() {
				return nil, 0, drwa.ErrFinalityImport
			}
			included[string(mb.GetHash())] = mb
		}
		previous := meta
		firstPartial := false
		for _, ref := range item.header.GetMetaBlockHashes() {
			if len(ref) != e.hasher.Size() {
				return nil, 0, drwa.ErrFinalityImport
			}
			if remaining <= len(ref) {
				return nil, 0, selectedMetaConfig("one-read budget")
			}
			raw, readErr := e.RetainedMetaHeader(ref)
			if readErr != nil {
				return nil, 0, selectedMetaLocalRecord("retained meta header read", readErr)
			}
			if len(raw) == 0 || !bytes.Equal(e.hasher.Compute(string(raw)), ref) {
				return nil, 0, selectedMetaLocalRecord("retained meta header bytes")
			}
			if len(raw) > remaining-len(ref) {
				return nil, 0, selectedMetaConfig("one-read budget")
			}
			remaining -= len(ref) + len(raw)
			// Hash-authenticated meta header: deterministic content checks.
			candidate, decodeErr := process.UnmarshalMetaHeader(e.marshaller, raw)
			if decodeErr != nil || check.IfNil(candidate) || candidate.GetShardID() != core.MetachainShardId ||
				e.history.validator.IsHeaderConstructionValid(candidate, previous) != nil ||
				e.history.integrity.Verify(candidate) != nil {
				return nil, 0, drwa.ErrFinalityImport
			}
			cross := candidate.GetMiniBlockHeadersWithDst(binding.Shard)
			state := completed[string(ref)]
			if state == nil {
				state = make(map[string]bool, len(cross))
				completed[string(ref)] = state
			}
			full := true
			for hash := range cross {
				mb, present := included[hash]
				if present {
					if item.header.IsHeaderV3() {
						state[hash] = true
					} else {
						state[hash] = mb.IsFinal()
					}
				}
				if !state[hash] {
					full = false
				}
			}
			if !full {
				firstPartial = true
			}
			if full && !firstPartial && candidate.GetNonce() > meta.GetNonce() {
				meta, metaHash = candidate, bytes.Clone(ref)
				delete(completed, string(ref))
			}
			previous = candidate
		}
		if item.header.IsHeaderV3() && e.history.localActivation != nil {
			active, activeErr := e.history.localActivation(item.header.GetEpoch(), item.header.GetRound())
			if activeErr != nil {
				return nil, 0, selectedMetaConfig("local activation", activeErr)
			}
			if active {
				record, found := recordByBlock[string(item.hash)]
				if found {
					// This node's own commit observation disagrees.
					if !record.Complete || !bytes.Equal(record.Parent, item.header.GetPrevHash()) || record.Shard != binding.Shard {
						return nil, 0, selectedMetaLocalRecord("context record disagrees with the replay")
					}
					if !bytes.Equal(record.Pre, preHash) || record.PreNonce != preNonce ||
						!bytes.Equal(record.Post, metaHash) || record.PostNonce != meta.GetNonce() ||
						!bytes.Equal(record.Genesis, binding.GenesisHash) || !bytes.Equal(record.Domain, binding.Domain) {
						return nil, 0, selectedMetaLocalRecord("context record disagrees with the replay")
					}
				}
			}
		}
		if remaining <= 0 {
			return nil, 0, selectedMetaConfig("one-read budget")
		}
	}
	// Detached reads cannot authorize a branch that changed during replay:
	// the same observations passed above in this invocation.
	_, selected, root := e.history.chain.GetLastExecutedBlockHeaderAndInfo()
	if !bytes.Equal(selected, binding.Predecessor) || !bytes.Equal(root, binding.Root) {
		return nil, 0, vm.DRWAContextChanged(drwa.ErrFinalityImport)
	}
	if err = e.acceptedNativeGenesisPreservingErrors(e.history, binding); err != nil {
		return nil, 0, vm.DRWAKeepClass(err, vm.DRWAContextChanged(drwa.ErrFinalityImport))
	}
	return bytes.Clone(metaHash), meta.GetNonce(), nil
}
