package processing

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"reflect"
	"strconv"

	"github.com/multiversx/mx-chain-core-go/core"
	"github.com/multiversx/mx-chain-core-go/core/check"
	"github.com/multiversx/mx-chain-core-go/data"
	"github.com/multiversx/mx-chain-go/process/drwa"
	"github.com/multiversx/mx-chain-go/storage"
	"github.com/multiversx/mx-chain-go/vm"
)

const initialNativeHistoryCursorKey = "DRWA/initial-native-history-cursor/1"

func initialNativeCursorStoreKey(mode uint8) []byte {
	if mode == initialNativeCanonical {
		return []byte(initialNativeHistoryCursorKey)
	}
	return []byte(initialNativeHistoryCursorKey + "/" + strconv.Itoa(int(mode)))
}

func (e *drwaFinalityEvidence) initialNativeCursorMaxBytes() int { return 1024 + 16*e.hasher.Size() }

// This is progress, not authority. A cold reader replays the selected prefix
// one header per call and compares its reconstructed state with the checkpoint.
type initialNativeHistoryCursor struct {
	Version       uint32
	Mode          uint8
	Binding       []byte
	Next          []byte
	ChildHash     []byte
	CarriedDigest []byte
	PendingCount  uint64
	First         bool
	Dormant       bool
	Completed     bool
	Digest        []byte

	child    data.HeaderHandler                         `json:"-"`
	carried  map[string]data.BaseExecutionResultHandler `json:"-"`
	saved    *initialNativeHistoryCursor                `json:"-"`
	callback uintptr                                    `json:"-"`

	// The extending checkpoint (drwaInitialHistoryCheckpoint.go). These are
	// rebuilt by every walk, including the cold replay of a saved cursor, so
	// they are never persisted with the progress record.
	checkpointIdentity []byte                   `json:"-"`
	checkpoint         *initialNativeCheckpoint `json:"-"`
	loaded             *initialNativeCheckpoint `json:"-"`
	anchor             *initialNativeCheckpoint `json:"-"`
	spilled            map[string]bool          `json:"-"`
	anchorStarted      bool                     `json:"-"`
	anchorFixed        bool                     `json:"-"`
	final              uint64                   `json:"-"`
	minOpen            uint64                   `json:"-"`
	anchorNonce        uint64                   `json:"-"`
}

const (
	initialNativeCanonical uint8 = iota + 1
	initialNativeState
	initialNativeOwnShard
)

func (e *drwaFinalityEvidence) initialNativeBindingDigest(binding drwa.NativeInitialPlaneBinding) ([]byte, error) {
	raw, err := json.Marshal(binding)
	if err != nil {
		return nil, drwa.ErrFinalityImport
	}
	return e.hasher.Compute(string(raw)), nil
}

func (e *drwaFinalityEvidence) initialNativeCursorDigest(cursor *initialNativeHistoryCursor) ([]byte, error) {
	copy := *cursor
	copy.Digest, copy.child, copy.carried, copy.saved, copy.callback = nil, nil, nil, nil, 0
	copy.checkpointIdentity, copy.checkpoint, copy.loaded, copy.anchor, copy.spilled = nil, nil, nil, nil, nil
	raw, err := json.Marshal(&copy)
	if err != nil || len(raw) > e.initialNativeCursorMaxBytes() {
		return nil, drwa.ErrFinalityImport
	}
	return e.hasher.Compute(string(raw)), nil
}

func (e *drwaFinalityEvidence) loadInitialNativeCursor(mode ...uint8) (*initialNativeHistoryCursor, error) {
	if e.retention == nil || e.retention.store == nil {
		return nil, nil
	}
	selectedMode := initialNativeCanonical
	if len(mode) != 0 {
		selectedMode = mode[0]
	}
	e.retention.mut.Lock()
	raw, err := e.retention.store.Get(initialNativeCursorStoreKey(selectedMode))
	e.retention.mut.Unlock()
	if errors.Is(err, storage.ErrKeyNotFound) {
		return nil, nil
	}
	// The saved cursor is this node's own progress record. A read failure
	// or bytes that are not a valid checkpoint are node-local.
	if err != nil || len(raw) == 0 || len(raw) > e.initialNativeCursorMaxBytes() {
		return nil, vm.DRWALocalRecordFault("INITIAL history cursor", drwa.ErrFinalityImport, err)
	}
	var saved initialNativeHistoryCursor
	if err := json.Unmarshal(raw, &saved); err != nil {
		return nil, vm.DRWALocalRecordFault("INITIAL history cursor", drwa.ErrFinalityImport, err)
	}
	if saved.Version != 1 ||
		len(saved.Digest) != e.hasher.Size() || len(saved.Binding) != e.hasher.Size() ||
		(!saved.Completed && len(saved.Next) != e.hasher.Size()) ||
		(saved.Completed && len(saved.Next) != 0) || len(saved.CarriedDigest) != e.hasher.Size() {
		return nil, vm.DRWALocalRecordFault("INITIAL history cursor", drwa.ErrFinalityImport)
	}
	digest, err := e.initialNativeCursorDigest(&saved)
	if err != nil || !bytes.Equal(digest, saved.Digest) {
		return nil, vm.DRWALocalRecordFault("INITIAL history cursor digest", drwa.ErrFinalityImport)
	}
	return &saved, nil
}

func (e *drwaFinalityEvidence) saveInitialNativeCursor(cursor *initialNativeHistoryCursor) error {
	if e.retention == nil || e.retention.store == nil {
		return nil // detached fixtures can resume in memory; installed INITIAL has retention
	}
	digest, err := e.initialNativeCursorDigest(cursor)
	if err != nil {
		return err
	}
	copy := *cursor
	copy.Digest, copy.child, copy.carried, copy.saved, copy.callback = digest, nil, nil, nil, 0
	raw, err := json.Marshal(&copy)
	if err != nil || len(raw) > e.initialNativeCursorMaxBytes() || len(raw) > e.retention.maxBytes {
		return drwa.ErrFinalityImport
	}
	e.retention.mut.Lock()
	err = e.retention.store.Put(initialNativeCursorStoreKey(cursor.Mode), raw)
	e.retention.mut.Unlock()
	if err != nil {
		// Persisting this node's own progress failed: node-local.
		return vm.DRWALocalRecordFault("INITIAL history cursor write", drwa.ErrFinalityImport, err)
	}
	return nil
}

func sameInitialNativeCursor(a, b *initialNativeHistoryCursor) bool {
	return a != nil && b != nil && a.Version == b.Version && a.Mode == b.Mode &&
		bytes.Equal(a.Binding, b.Binding) && bytes.Equal(a.Next, b.Next) &&
		bytes.Equal(a.ChildHash, b.ChildHash) && bytes.Equal(a.CarriedDigest, b.CarriedDigest) &&
		a.PendingCount == b.PendingCount &&
		a.First == b.First && a.Dormant == b.Dormant && a.Completed == b.Completed
}

func (e *drwaFinalityEvidence) initialNativeCarriedDigest(cursor *initialNativeHistoryCursor,
	hash []byte, result data.BaseExecutionResultHandler) error {
	if result == nil {
		return drwa.ErrFinalityImport
	}
	raw, err := e.marshaller.Marshal(result)
	if err != nil || len(raw) > drwa.NativeHeaderMaxBytes {
		return fmt.Errorf("%w: selected carried cursor item %d exceeds %d", drwa.ErrFinalityImport, len(raw), drwa.NativeHeaderMaxBytes)
	}
	item := e.hasher.Compute(string(hash) + string(raw))
	for i := range cursor.CarriedDigest {
		cursor.CarriedDigest[i] ^= item[i]
	}
	return nil
}

// A full-depth INITIAL call authenticates one ancestor and at most one root.
// Incomplete progress is a refusal; a retry continues without a depth cutoff.
func (e *drwaFinalityEvidence) resumeInitialNativeHistory(binding drwa.NativeInitialPlaneBinding,
	mode uint8, verify func([]byte, bool) error, visit func(data.HeaderHandler) error, labels ...[]byte) (retErr error) {
	if e == nil || e.history == nil || e.hasher == nil {
		return e.nativeHistoryUnbound("INITIAL cursor")
	}
	if mode < initialNativeCanonical || mode > initialNativeOwnShard {
		return drwa.ErrFinalityImport
	}
	e.initialNativeCursorMu.Lock()
	defer e.initialNativeCursorMu.Unlock()
	advanced := false
	defer func() {
		if retErr != nil && !advanced {
			e.initialNativeCursor = nil
		}
	}()
	h := e.history
	if err := e.initialCursorGenesis(h, binding); err != nil {
		return err
	}
	if _, _, err := e.readSelectedNativeHistoryParent(h, binding, selectedHistoryInitialCursor); err != nil {
		return err
	}
	identity, err := e.initialNativeBindingDigest(binding)
	if err != nil {
		return err
	}
	callback := uintptr(0)
	if verify != nil {
		callback = reflect.ValueOf(verify).Pointer()
	}
	if visit != nil {
		callback ^= reflect.ValueOf(visit).Pointer()
	}
	var semantics, checkpointIdentity []byte
	if len(labels) != 0 {
		semantics = labels[0]
	}
	if len(semantics) != 0 {
		checkpointIdentity, err = e.initialNativeCheckpointIdentity(binding, mode, semantics)
		if err != nil {
			return err
		}
	}
	cursor := e.initialNativeCursor
	if cursor == nil || cursor.Mode != mode || !bytes.Equal(cursor.Binding, identity) || cursor.callback != callback ||
		!bytes.Equal(cursor.checkpointIdentity, checkpointIdentity) {
		saved, loadErr := e.loadInitialNativeCursor(mode)
		if loadErr != nil {
			return loadErr
		}
		if saved != nil && (saved.Mode != mode || !bytes.Equal(saved.Binding, identity)) {
			saved = nil
		}
		if saved != nil && saved.Completed && checkpointIdentity != nil {
			// A completed record of this same checkpointed walk is not
			// progress to confirm: that walk wrote this node's checkpoint,
			// and a new walk splices on it (S'_X = S_X). Replaying it would
			// walk to genesis through history entry 292 has pruned (a second
			// INITIAL walk of one block, or the operation after the per-block
			// extension, or the same block after a restart).
			saved = nil
		}
		var checkpoint *initialNativeCheckpoint
		if checkpointIdentity != nil {
			// Option (a): this node's own checkpoint is trusted; a record
			// failing its own digest is a local record fault.
			checkpoint, loadErr = e.loadInitialNativeCheckpoint(checkpointIdentity)
			if loadErr != nil {
				return loadErr
			}
		}
		cursor = &initialNativeHistoryCursor{Version: 1, Mode: mode, Binding: identity,
			Next: bytes.Clone(binding.Predecessor), CarriedDigest: make([]byte, e.hasher.Size()),
			First: true, carried: make(map[string]data.BaseExecutionResultHandler), saved: saved, callback: callback,
			checkpointIdentity: checkpointIdentity, checkpoint: checkpoint, loaded: checkpoint, spilled: make(map[string]bool)}
		e.initialNativeCursor = cursor
	}
	if cursor.Completed {
		return nil
	}
	// R-6 per-step metering under the per-type native record bound.
	remaining := drwa.NativeRecordStepBytes(e.hasher.Size())
	hash := bytes.Clone(cursor.Next)
	parent, err := e.readCanonicalStoredHeader(h, hash, &remaining, selectedHistoryInitialCursor)
	if err != nil {
		return fmt.Errorf("%w: selected cursor header read", err)
	}
	if cursor.child != nil && h.validator.IsHeaderConstructionValid(cursor.child, parent) != nil {
		return drwa.ErrFinalityImport
	}
	genesis := bytes.Equal(hash, h.genesisHash)
	if genesis {
		if verify != nil {
			if len(cursor.carried) != 0 || cursor.PendingCount != 0 ||
				!bytes.Equal(cursor.CarriedDigest, make([]byte, e.hasher.Size())) || len(parent.GetRootHash()) != e.hasher.Size() {
				return drwa.ErrFinalityImport
			}
			if err = verify(bytes.Clone(parent.GetRootHash()), true); err != nil {
				return err
			}
		}
		if mode == initialNativeOwnShard && cursor.First {
			return drwa.ErrFinalityImport
		}
		cursor.Completed = true
		cursor.ChildHash, cursor.child = hash, parent
		cursor.Next = nil
	} else {
		if parent.GetNonce() <= h.genesisNonce || !bytes.Equal(parent.GetChainID(), h.chainID) || h.integrity.Verify(parent) != nil {
			return drwa.ErrFinalityImport
		}
		finalNonce, _, _ := h.chain.GetFinalBlockInfo()
		cursor.trackCheckpointAnchor(parent, bytes.Equal(hash, binding.Predecessor), finalNonce)
		if visit != nil {
			if err = visit(parent); err != nil {
				return err
			}
		}
		if verify != nil {
			remaining = drwa.NativeRecordStepBytes(e.hasher.Size())
			consumed := cursor.carried[string(hash)]
			if !bytes.Equal(hash, binding.Predecessor) {
				if consumed == nil {
					consumed, err = e.readInitialNativePending(cursor, hash)
					if err != nil {
						return err
					}
					if consumed != nil {
						cursor.carried[string(hash)] = consumed
					}
				}
			}
			root, rootErr := e.selectedHistoryRoot(h, parent, hash, binding, cursor.carried, &remaining, selectedHistoryInitialCursor)
			if rootErr != nil {
				return fmt.Errorf("%w: selected cursor committed root", rootErr)
			}
			if consumed != nil {
				if err = e.initialNativeCarriedDigest(cursor, hash, consumed); err != nil {
					return err
				}
				if cursor.PendingCount == 0 {
					return drwa.ErrFinalityImport
				}
				cursor.PendingCount--
				if err = e.removeInitialNativePending(cursor, hash); err != nil {
					return err
				}
				delete(cursor.spilled, string(hash))
			}
			if err = verify(root, false); err != nil {
				if !bytes.Equal(hash, binding.Predecessor) && core.IsGetNodeFromDBError(vm.DRWAOriginalError(err)) {
					// OQ-1 (B): a committed historical root (never the
					// executed predecessor's, which the walk takes from the
					// binding) whose trie this node no longer holds.
					return errors.Join(drwa.InitialHistoryUnavailableFault(), err)
				}
				return err
			}
			if err = selectedHistoryCarriedResults(h, parent, cursor.carried, e.hasher.Size()); err != nil {
				return err
			}
			for _, result := range parent.GetExecutionResultsHandlers() {
				if err = e.initialNativeCarriedDigest(cursor, result.GetHeaderHash(), result); err != nil {
					return err
				}
				if err = e.writeInitialNativePending(cursor, result.GetHeaderHash(), hash); err != nil {
					return err
				}
				if cursor.spilled != nil {
					cursor.spilled[string(result.GetHeaderHash())] = true
				}
				cursor.PendingCount++
			}
			cursor.trackCarriedAbove(parent)
			for target := range cursor.carried {
				if target != string(parent.GetPrevHash()) {
					delete(cursor.carried, target)
				}
			} // only the immediate predecessor's bounded result may stay live
		}
		cursor.ChildHash, cursor.child = hash, parent
		cursor.Next = bytes.Clone(parent.GetPrevHash())
		if verify == nil {
			cursor.trackCarriedAbove(parent)
		}
		spliced, spliceErr := e.afterCheckpointStep(cursor, parent, h.genesisNonce)
		if spliceErr != nil {
			return spliceErr
		}
		if spliced {
			// The splice lemma: the walk below X is the one this node's
			// checkpoint already established, so the walk is complete.
			cursor.Completed = true
			cursor.Next = nil
		}
	}
	if err = e.initialCursorGenesis(h, binding); err != nil {
		return err
	}
	if _, _, err = e.readSelectedNativeHistoryParent(h, binding, selectedHistoryInitialCursor); err != nil {
		return err
	}
	if cursor.saved != nil {
		if bytes.Equal(cursor.Next, cursor.saved.Next) {
			if !sameInitialNativeCursor(cursor, cursor.saved) {
				// The replay disagrees with this node's own saved
				// checkpoint: a local record fault, node-local.
				return vm.DRWALocalRecordFault("INITIAL history checkpoint", drwa.ErrFinalityImport)
			}
			cursor.saved = nil
		}
		if cursor.saved != nil {
			advanced = true
			return drwa.ErrInitialHistoryIncomplete
		}
	}
	if cursor.Completed {
		if err = e.completeInitialCheckpoint(cursor); err != nil {
			e.initialNativeCursor = nil
			return err
		}
	}
	if err = e.saveInitialNativeCursor(cursor); err != nil {
		e.initialNativeCursor = nil
		return err
	}
	advanced = true
	if cursor.Completed {
		return nil
	}
	return drwa.ErrInitialHistoryIncomplete
}

func (e *drwaFinalityEvidence) meteredInitialNativeHistory(binding drwa.NativeInitialPlaneBinding,
	mode uint8, verify func([]byte, bool) error, visit func(data.HeaderHandler) error, semantics ...[]byte) error {
	var label []byte
	if len(semantics) != 0 {
		label = semantics[0]
	}
	if e != nil {
		e.initialCompositeMu.Lock()
		active := e.initialCompositeActive
		complete := active && e.initialCompositeDone[mode]
		compositeBinding := bytes.Clone(e.initialCompositeBinding)
		if !active {
			e.initialCompositeDone = nil
			e.initialCompositeMetaHash = nil
		}
		e.initialCompositeMu.Unlock()
		if active {
			if e.history == nil || e.hasher == nil {
				return e.nativeHistoryUnbound("INITIAL composite walk")
			}
			identity, err := e.initialNativeBindingDigest(binding)
			if err != nil || !bytes.Equal(identity, compositeBinding) {
				return drwa.ErrFinalityImport
			}
		}
		if complete {
			if e.history == nil {
				return e.nativeHistoryUnbound("INITIAL completed composite walk")
			}
			if err := e.initialCursorGenesis(e.history, binding); err != nil {
				return err
			}
			_, _, err := e.readSelectedNativeHistoryParent(e.history, binding, selectedHistoryInitialCursor)
			return err
		}
		e.initialNativeCursorMu.Lock()
		if !active && e.initialNativeCursor != nil && e.initialNativeCursor.Completed {
			e.initialNativeCursor = nil
		}
		e.initialNativeCursorMu.Unlock()
	}
	for step := 0; step < drwa.NativeInitialHistoryStepsPerInvocation; step++ {
		err := e.resumeInitialNativeHistory(binding, mode, verify, visit, label)
		if !errors.Is(err, drwa.ErrInitialHistoryIncomplete) {
			// OQ-1 (B): the one policy point (drwaInitialHistoryAvailability.go).
			err = e.applyInitialHistoryPolicy(initialHistoryWalkName(mode), err)
			if err == nil {
				e.initialCompositeMu.Lock()
				if e.initialCompositeActive {
					if e.initialCompositeDone == nil {
						e.initialCompositeDone = make(map[uint8]bool)
					}
					e.initialCompositeDone[mode] = true
				} else {
					e.initialNativeCursorMu.Lock()
					e.initialNativeCursor = nil
					e.initialNativeCursorMu.Unlock()
				}
				e.initialCompositeMu.Unlock()
			}
			return err
		}
	}
	// The walk resumes this node's own persisted cursor and advances at most
	// the per-invocation steps. Whether this invocation completes depends on
	// this node's progress, not on committed data: node-local work this node
	// completes by retrying (pending, never latched). The sentinel is kept for
	// the composite deferral and retry loops (errors.Is).
	e.logInitialNativeHistoryPending(binding, mode)
	return drwa.NativeWorkPending(drwa.ErrInitialHistoryIncomplete)
}

// logInitialNativeHistoryPending is one line per attempt that this node must
// retry because its INITIAL native history cursor has not reached genesis.
func (e *drwaFinalityEvidence) logInitialNativeHistoryPending(binding drwa.NativeInitialPlaneBinding, mode uint8) {
	var nonce, reached uint64
	if e.history != nil && e.history.chain != nil {
		if prior, _, _ := e.history.chain.GetLastExecutedBlockHeaderAndInfo(); !check.IfNil(prior) {
			nonce = prior.GetNonce() + 1
		}
	}
	var next []byte
	e.initialNativeCursorMu.Lock()
	if cursor := e.initialNativeCursor; cursor != nil {
		next = bytes.Clone(cursor.Next)
		if !check.IfNil(cursor.child) {
			reached = cursor.child.GetNonce()
		}
	}
	e.initialNativeCursorMu.Unlock()
	log.Warn("DRWA INITIAL native history pending on this node, the block is retried",
		"nonce", nonce, "mode", mode, "predecessor", binding.Predecessor, "cursor nonce", reached, "cursor next", next)
}

// initialCursorGenesis is acceptedNativeGenesis for the INITIAL cursor. An
// unavailable identity record of this node and the persisted registry
// settlement readiness (RegistrySettlementReady, already vm.ErrDRWAExecution)
// are node-local and keep that class; a genesis mismatch stays a refusal.
func (e *drwaFinalityEvidence) initialCursorGenesis(h *nativeAcceptedHistory, binding drwa.NativeInitialPlaneBinding) error {
	if h == nil || h.deployment == nil {
		return drwa.ErrFinalityImport
	}
	if h.deployment() == nil {
		return vm.DRWAConfigFault("INITIAL plane deployment identity", drwa.ErrFinalityImport)
	}
	err := e.acceptedNativeGenesisPreservingErrors(h, binding)
	if err == nil {
		return nil
	}
	if errors.Is(err, vm.ErrDRWAExecution) {
		return err
	}
	return drwa.ErrFinalityImport
}

func (e *drwaFinalityEvidence) BeginNativeInitialComposite(binding drwa.NativeInitialPlaneBinding) error {
	if e == nil || e.history == nil {
		return e.nativeHistoryUnbound("INITIAL composite")
	}
	identity, err := e.initialNativeBindingDigest(binding)
	if err != nil {
		return err
	}
	e.initialCompositeMu.Lock()
	defer e.initialCompositeMu.Unlock()
	if !bytes.Equal(e.initialCompositeBinding, identity) {
		e.initialCompositeDone = nil
		e.initialCompositeMetaHash = nil
		e.initialCompositeBinding = identity
	}
	e.initialCompositeActive = true
	return nil
}

func (e *drwaFinalityEvidence) EndNativeInitialComposite(incomplete bool) {
	if e == nil {
		return
	}
	e.initialCompositeMu.Lock()
	e.initialCompositeActive = false
	if !incomplete {
		e.initialCompositeBinding = nil
		e.initialCompositeDone = nil
		e.initialCompositeMetaHash = nil
	}
	e.initialCompositeMu.Unlock()
	if !incomplete {
		e.initialNativeCursorMu.Lock()
		e.initialNativeCursor = nil
		e.initialNativeCursorMu.Unlock()
	}
}

var _ drwa.NativeInitialCompositeProgress = (*drwaFinalityEvidence)(nil)
