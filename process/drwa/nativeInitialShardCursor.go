package drwa

import (
	"bytes"
	"encoding/json"
	"errors"
	"reflect"

	"github.com/multiversx/mx-chain-core-go/core"
	"github.com/multiversx/mx-chain-core-go/core/check"
	"github.com/multiversx/mx-chain-core-go/data"
	"github.com/multiversx/mx-chain-core-go/data/block"
	"github.com/multiversx/mx-chain-go/process"
	"github.com/multiversx/mx-chain-go/storage"
	"github.com/multiversx/mx-chain-go/vm"
)

// InitialShardHistoryCursorStore is supplied by the installed native retention
// owner. Saved progress is rechecked from the selected tip on every cold open.
type InitialShardHistoryCursorStore interface {
	ReadInitialShardHistoryCursor() ([]byte, error)
	WriteInitialShardHistoryCursor([]byte) error
}

// InitialShardPendingCarrierStore spills locators, not authority. A consumed
// result is reread from its hash-authenticated native carrier.
type InitialShardPendingCarrierStore interface {
	ReadInitialShardPendingCarrier(identity, target []byte) ([]byte, error)
	WriteInitialShardPendingCarrier(identity, target, carrier []byte) error
	RemoveInitialShardPendingCarrier(identity, target []byte) error
}

type initialShardHistoryCursor struct {
	Version       uint32
	Identity      []byte
	Next          []byte
	ChildHash     []byte
	CarriedDigest []byte
	PendingCount  uint64
	FoundAnchor   bool
	Completed     bool
	Digest        []byte

	child    data.HeaderHandler                    `json:"-"`
	carried  map[string]*block.MetaExecutionResult `json:"-"`
	saved    *initialShardHistoryCursor            `json:"-"`
	callback uintptr                               `json:"-"`

	// The extending checkpoint (nativeInitialShardCheckpoint.go), rebuilt by
	// every walk including the cold replay of a saved cursor.
	checkpointIdentity []byte                  `json:"-"`
	checkpoint         *initialShardCheckpoint `json:"-"`
	loaded             *initialShardCheckpoint `json:"-"`
	anchor             *initialShardCheckpoint `json:"-"`
	spilled            map[string]bool         `json:"-"`
	anchorStarted      bool                    `json:"-"`
	anchorFixed        bool                    `json:"-"`
	final              uint64                  `json:"-"`
	minOpen            uint64                  `json:"-"`
	anchorNonce        uint64                  `json:"-"`
}

func (f *FinalityImport) shardCursorMaxBytes() int { return 1024 + 16*f.args.Hasher.Size() }

func (r *nativeInitialShardMetaReader) cursorIdentity(history nativeInitialShardHistoryData) ([]byte, error) {
	a := history.anchor
	if a == nil {
		return nil, ErrFinalityImport
	}
	raw, err := json.Marshal(struct {
		Binding                         NativeInitialPlaneBinding
		Meta, Candidate, Executed, Root []byte
		Nonce                           uint64
		Epoch                           uint32
		Round                           uint64
	}{history.binding, a.metaHash, a.candidateHash, a.executedHash, a.root, a.nonce, a.epoch, a.round})
	if err != nil || len(raw) > r.owner.shardCursorMaxBytes() {
		return nil, ErrFinalityImport
	}
	return r.owner.args.Hasher.Compute(string(raw)), nil
}

func (f *FinalityImport) shardCursorDigest(cursor *initialShardHistoryCursor) ([]byte, error) {
	copy := *cursor
	copy.Digest, copy.child, copy.carried, copy.saved, copy.callback = nil, nil, nil, nil, 0
	copy.checkpointIdentity, copy.checkpoint, copy.loaded, copy.anchor, copy.spilled = nil, nil, nil, nil, nil
	raw, err := json.Marshal(&copy)
	if err != nil || len(raw) > f.shardCursorMaxBytes() {
		return nil, ErrFinalityImport
	}
	return f.args.Hasher.Compute(string(raw)), nil
}

func (f *FinalityImport) loadShardHistoryCursor() (*initialShardHistoryCursor, error) {
	store, ok := f.args.Source.(InitialShardHistoryCursorStore)
	if !ok {
		return nil, nil // detached fixtures have only in-memory progress
	}
	raw, err := store.ReadInitialShardHistoryCursor()
	if errors.Is(err, storage.ErrKeyNotFound) {
		return nil, nil
	}
	// The saved cursor is this node's own progress record. A read failure
	// or bytes that are not a valid checkpoint are this node's storage, never
	// a fact of the chain: node-local.
	if err != nil || len(raw) == 0 || len(raw) > f.shardCursorMaxBytes() {
		if vm.ClassOfDRWAError(err) == vm.DRWAPending {
			return nil, err
		}
		return nil, vm.DRWALocalRecordFault("INITIAL shard history cursor", ErrFinalityImport, err)
	}
	var cursor initialShardHistoryCursor
	if json.Unmarshal(raw, &cursor) != nil || cursor.Version != 1 ||
		len(cursor.Identity) != f.args.Hasher.Size() || len(cursor.CarriedDigest) != f.args.Hasher.Size() ||
		len(cursor.Digest) != f.args.Hasher.Size() ||
		(!cursor.Completed && len(cursor.Next) != f.args.Hasher.Size()) ||
		(cursor.Completed && len(cursor.Next) != 0) {
		return nil, vm.DRWALocalRecordFault("INITIAL shard history cursor", ErrFinalityImport)
	}
	digest, err := f.shardCursorDigest(&cursor)
	if err != nil || !bytes.Equal(digest, cursor.Digest) {
		return nil, vm.DRWALocalRecordFault("INITIAL shard history cursor digest", ErrFinalityImport)
	}
	return &cursor, nil
}

func (f *FinalityImport) saveShardHistoryCursor(cursor *initialShardHistoryCursor) error {
	store, ok := f.args.Source.(InitialShardHistoryCursorStore)
	if !ok {
		return nil
	}
	digest, err := f.shardCursorDigest(cursor)
	if err != nil {
		return err
	}
	copy := *cursor
	copy.Digest, copy.child, copy.carried, copy.saved, copy.callback = digest, nil, nil, nil, 0
	raw, err := json.Marshal(&copy)
	if err != nil || len(raw) > f.shardCursorMaxBytes() {
		return ErrFinalityImport
	}
	if err = store.WriteInitialShardHistoryCursor(raw); err != nil {
		// Persisting this node's own progress failed: node-local.
		return vm.DRWALocalRecordFault("INITIAL shard history cursor write", ErrFinalityImport, err)
	}
	return nil
}

func sameShardHistoryCursor(a, b *initialShardHistoryCursor) bool {
	return a != nil && b != nil && a.Version == b.Version &&
		bytes.Equal(a.Identity, b.Identity) && bytes.Equal(a.Next, b.Next) &&
		bytes.Equal(a.ChildHash, b.ChildHash) && bytes.Equal(a.CarriedDigest, b.CarriedDigest) &&
		a.PendingCount == b.PendingCount &&
		a.FoundAnchor == b.FoundAnchor && a.Completed == b.Completed
}

func (f *FinalityImport) updateShardCarriedDigest(cursor *initialShardHistoryCursor,
	hash []byte, result *block.MetaExecutionResult) error {
	if result == nil {
		return ErrFinalityImport
	}
	raw, err := f.args.Marshaller.Marshal(result)
	if err != nil || len(raw) > NativeHeaderMaxBytes {
		return ErrFinalityImport
	}
	item := f.args.Hasher.Compute(string(hash) + string(raw))
	for i := range cursor.CarriedDigest {
		cursor.CarriedDigest[i] ^= item[i]
	}
	return nil
}

func (r *nativeInitialShardMetaReader) readShardPending(cursor *initialShardHistoryCursor, target []byte) (*block.MetaExecutionResult, error) {
	store, ok := r.owner.args.Source.(InitialShardPendingCarrierStore)
	if !ok {
		return nil, nil // a missing V3 result still refuses at the committed-root check
	}
	carrierHash, err := store.ReadInitialShardPendingCarrier(cursor.Identity, target)
	if errors.Is(err, storage.ErrKeyNotFound) {
		return nil, nil
	}
	if err != nil || len(carrierHash) != r.owner.args.Hasher.Size() {
		// The spilled locator is this node's own record: node-local.
		if vm.ClassOfDRWAError(err) == vm.DRWAPending {
			return nil, err
		}
		return nil, vm.DRWALocalRecordFault("INITIAL shard pending carrier locator", ErrFinalityImport, err)
	}
	raw, err := r.readWalk(carrierHash)
	if err != nil {
		return nil, err
	}
	carrier, err := process.UnmarshalMetaHeader(r.owner.args.Marshaller, raw)
	if err != nil || check.IfNil(carrier) || r.owner.args.Integrity.Verify(carrier) != nil {
		return nil, ErrFinalityImport
	}
	encoded, err := r.owner.args.Marshaller.Marshal(carrier)
	if err != nil || !bytes.Equal(encoded, raw) {
		return nil, ErrFinalityImport
	}
	var found *block.MetaExecutionResult
	for _, item := range carrier.GetExecutionResultsHandlers() {
		meta, valid := item.(*block.MetaExecutionResult)
		if !valid || meta == nil || meta.ExecutionResult == nil || meta.ExecutionResult.BaseExecutionResult == nil ||
			len(meta.GetHeaderHash()) != r.owner.args.Hasher.Size() {
			return nil, ErrFinalityImport
		}
		if bytes.Equal(meta.GetHeaderHash(), target) {
			if found != nil {
				return nil, ErrFinalityImport
			}
			found = meta
		}
	}
	if found == nil {
		// This node's locator names an authenticated carrier that does not
		// carry the target: the local spill is wrong, not the chain.
		return nil, vm.DRWALocalRecordFault("INITIAL shard pending carrier", ErrFinalityImport)
	}
	return found, nil
}

// Each call consumes one retained ancestor, one root and its bounded native
// result list. An incomplete read refuses admission and persists its cursor.
func (r *nativeInitialShardMetaReader) resume(history nativeInitialShardHistoryData,
	verifyRoot func([]byte, bool) error) (retErr error) {
	f, b, a := r.owner, history.binding, history.anchor
	size := f.args.Hasher.Size()
	if a == nil || verifyRoot == nil || b.Shard != f.args.SelfShardID || b.Shard == core.MetachainShardId ||
		!bytes.Equal(a.candidateHash, b.Executing) || len(a.executedHash) != size ||
		len(a.root) != size || len(b.GenesisHash) != size || len(b.GenesisRoot) != size ||
		f.args.MetaControlInitial == nil || f.args.InitialPlaneDeploymentIdentity == nil {
		return ErrFinalityImport
	}
	f.initialShardHistoryMu.Lock()
	defer f.initialShardHistoryMu.Unlock()
	advanced := false
	defer func() {
		if retErr != nil && !advanced && !errors.Is(retErr, ErrInitialHistoryIncomplete) {
			f.initialShardHistory = nil
		}
	}()
	deployment := f.args.InitialPlaneDeploymentIdentity()
	if deployment == nil {
		// This node's open identity record is unavailable: node-local.
		return vm.DRWAConfigFault("INITIAL plane deployment identity", ErrFinalityImport)
	}
	if !bytes.Equal(deployment.GenesisHash(), b.GenesisHash) || !bytes.Equal(deployment.Domain(), b.Domain) {
		return ErrFinalityImport
	}
	genesis := &block.MetaBlock{}
	if err := f.args.Marshaller.Unmarshal(genesis, deployment.Header()); err != nil ||
		!bytes.Equal(genesis.RootHash, b.GenesisRoot) || a.nonce < genesis.Nonce {
		return ErrFinalityImport
	}
	identity, err := r.cursorIdentity(history)
	if err != nil {
		return err
	}
	callback := reflect.ValueOf(verifyRoot).Pointer()
	checkpointIdentity, err := r.shardCheckpointIdentity(history)
	if err != nil {
		return err
	}
	cursor := f.initialShardHistory
	if cursor == nil || !bytes.Equal(cursor.Identity, identity) || cursor.callback != callback {
		saved, loadErr := f.loadShardHistoryCursor()
		if loadErr != nil {
			return loadErr
		}
		if saved != nil && !bytes.Equal(saved.Identity, identity) {
			saved = nil
		}
		if saved != nil && saved.Completed {
			// A completed record of this same walk is not progress to
			// confirm: it wrote this node's checkpoint, on which a new walk
			// splices. Replaying it would walk pruned history (entry 292).
			saved = nil
		}
		// Option (a): this node's own checkpoint is trusted; bytes failing
		// its own digest are a local record fault.
		checkpoint, loadErr := f.loadShardCheckpoint(checkpointIdentity)
		if loadErr != nil {
			return loadErr
		}
		cursor = &initialShardHistoryCursor{Version: 1, Identity: identity, Next: bytes.Clone(a.metaHash),
			CarriedDigest: make([]byte, size), carried: make(map[string]*block.MetaExecutionResult),
			saved: saved, callback: callback, checkpointIdentity: checkpointIdentity, checkpoint: checkpoint,
			loaded: checkpoint, spilled: make(map[string]bool)}
		f.initialShardHistory = cursor
	}
	if cursor.Completed {
		return nil
	}
	hash := bytes.Clone(cursor.Next)
	// A delayed carrier can consume the remaining allowance. Authenticate it
	// first and retain only this one bounded result until a later invocation
	// can read the target header; the saved cursor is still replayed on cold open.
	if cursor.carried[string(hash)] == nil {
		pending, pendingErr := r.readShardPending(cursor, hash)
		if pendingErr != nil {
			return pendingErr
		}
		if pending != nil {
			cursor.carried[string(hash)] = pending
		}
	}
	raw, err := r.readWalk(hash)
	if err != nil {
		return err
	}
	current, err := process.UnmarshalMetaHeader(f.args.Marshaller, raw)
	if err != nil || check.IfNil(current) {
		return ErrFinalityImport
	}
	encoded, err := f.args.Marshaller.Marshal(current)
	if err != nil || !bytes.Equal(encoded, raw) ||
		(cursor.child != nil && (current.GetNonce() >= cursor.child.GetNonce() ||
			f.args.Validator.IsHeaderConstructionValid(cursor.child, current) != nil)) {
		return ErrFinalityImport
	}
	isGenesis := bytes.Equal(hash, b.GenesisHash)
	if isGenesis {
		if !bytes.Equal(raw, deployment.Header()) || len(cursor.carried) != 0 || cursor.PendingCount != 0 ||
			!bytes.Equal(cursor.CarriedDigest, make([]byte, size)) {
			return ErrFinalityImport
		}
	} else if current.GetNonce() <= genesis.Nonce ||
		!bytes.Equal(current.GetChainID(), f.args.MetaControlInitial.ChainID) || f.args.Integrity.Verify(current) != nil {
		return ErrFinalityImport
	}
	if !current.IsHeaderV3() && current.GetNonce() > a.nonce {
		return ErrFinalityImport
	}
	if !isGenesis {
		cursor.trackShardCheckpointAnchor(current, a.nonce)
	}
	if current.GetNonce() <= a.nonce {
		consumed := cursor.carried[string(hash)]
		root, rootErr := initialShardMetaRoot(current, hash, cursor.carried, size)
		if rootErr != nil {
			return rootErr
		}
		if consumed != nil {
			if err = f.updateShardCarriedDigest(cursor, hash, consumed); err != nil {
				return err
			}
			if cursor.PendingCount == 0 {
				return ErrFinalityImport
			}
			cursor.PendingCount--
			if store, ok := f.args.Source.(InitialShardPendingCarrierStore); ok {
				if err = store.RemoveInitialShardPendingCarrier(cursor.Identity, hash); err != nil {
					return vm.DRWALocalRecordFault("INITIAL shard pending carrier removal", ErrFinalityImport, err)
				}
				delete(cursor.spilled, string(hash))
			}
		}
		if current.GetNonce() == a.nonce {
			if !bytes.Equal(hash, a.executedHash) || !bytes.Equal(root, a.root) ||
				current.GetEpoch() != a.epoch || current.GetRound() != a.round {
				return ErrFinalityImport
			}
			cursor.FoundAnchor = true
		}
		if err = verifyRoot(root, isGenesis); err != nil {
			return err
		}
	}
	if isGenesis {
		if !cursor.FoundAnchor {
			return ErrFinalityImport
		}
		cursor.Completed = true
		cursor.Next = nil
	} else {
		store, hasStore := f.args.Source.(InitialShardPendingCarrierStore)
		for _, result := range current.GetExecutionResultsHandlers() {
			meta, metaOK := result.(*block.MetaExecutionResult)
			if !metaOK || meta == nil || meta.ExecutionResult == nil || meta.ExecutionResult.BaseExecutionResult == nil ||
				len(meta.GetHeaderHash()) != size || meta.GetHeaderNonce() <= genesis.Nonce ||
				meta.GetHeaderNonce() > a.nonce || meta.GetHeaderNonce() >= current.GetNonce() ||
				cursor.carried[string(meta.GetHeaderHash())] != nil {
				return ErrFinalityImport
			}
			cursor.carried[string(meta.GetHeaderHash())] = meta
			if err = f.updateShardCarriedDigest(cursor, meta.GetHeaderHash(), meta); err != nil {
				return err
			}
			if !bytes.Equal(meta.GetHeaderHash(), current.GetPrevHash()) {
				if !hasStore {
					return ErrFinalityImport
				}
				if err = store.WriteInitialShardPendingCarrier(cursor.Identity, meta.GetHeaderHash(), hash); err != nil {
					// Spilling to this node's own store failed: node-local.
					if vm.ClassOfDRWAError(err) == vm.DRWAPending {
						return err
					}
					return vm.DRWALocalRecordFault("INITIAL shard pending carrier spill", ErrFinalityImport, err)
				}
				if cursor.spilled != nil {
					cursor.spilled[string(meta.GetHeaderHash())] = true
				}
			}
			cursor.PendingCount++
		}
		cursor.trackShardCarriedAbove(current)
		for target := range cursor.carried {
			if target != string(current.GetPrevHash()) {
				delete(cursor.carried, target)
			}
		} // only the immediate predecessor's bounded result may stay live
		cursor.Next = bytes.Clone(current.GetPrevHash())
	}
	cursor.ChildHash, cursor.child = hash, current
	if !isGenesis {
		spliced, spliceErr := f.afterShardCheckpointStep(cursor, current, genesis.Nonce)
		if spliceErr != nil {
			return spliceErr
		}
		if spliced {
			// The splice lemma: the walk below X is the one this node's
			// checkpoint already established.
			cursor.Completed = true
			cursor.Next = nil
		}
	}
	if cursor.saved != nil {
		if bytes.Equal(cursor.Next, cursor.saved.Next) {
			if !sameShardHistoryCursor(cursor, cursor.saved) {
				// The replay disagrees with this node's own saved
				// checkpoint: a local record fault, node-local.
				return vm.DRWALocalRecordFault("INITIAL shard history checkpoint", ErrFinalityImport)
			}
			cursor.saved = nil
		}
		if cursor.saved != nil {
			advanced = true
			return ErrInitialHistoryIncomplete
		}
	}
	if cursor.Completed {
		if err = f.completeShardCheckpoint(cursor); err != nil {
			return err
		}
	}
	if err = f.saveShardHistoryCursor(cursor); err != nil {
		return err
	}
	advanced = true
	if cursor.Completed {
		return nil
	}
	return ErrInitialHistoryIncomplete
}
