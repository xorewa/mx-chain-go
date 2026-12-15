package processing

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"reflect"
	"strconv"

	"github.com/multiversx/mx-chain-core-go/data"
	"github.com/multiversx/mx-chain-go/process/drwa"
	"github.com/multiversx/mx-chain-go/storage"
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
	if err != nil || len(raw) == 0 || len(raw) > e.initialNativeCursorMaxBytes() {
		return nil, drwa.ErrFinalityImport
	}
	var saved initialNativeHistoryCursor
	if json.Unmarshal(raw, &saved) != nil || saved.Version != 1 ||
		len(saved.Digest) != e.hasher.Size() || len(saved.Binding) != e.hasher.Size() ||
		(!saved.Completed && len(saved.Next) != e.hasher.Size()) ||
		(saved.Completed && len(saved.Next) != 0) || len(saved.CarriedDigest) != e.hasher.Size() {
		return nil, drwa.ErrFinalityImport
	}
	digest, err := e.initialNativeCursorDigest(&saved)
	if err != nil || !bytes.Equal(digest, saved.Digest) {
		return nil, drwa.ErrFinalityImport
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
		return errors.Join(drwa.ErrFinalityImport, err)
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
	if err != nil || len(raw) > e.history.maxBytes {
		return fmt.Errorf("%w: selected carried cursor item %d exceeds %d", drwa.ErrFinalityImport, len(raw), e.history.maxBytes)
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
	mode uint8, verify func([]byte, bool) error, visit func(data.HeaderHandler) error) (retErr error) {
	if e == nil || e.history == nil || e.hasher == nil || mode < initialNativeCanonical || mode > initialNativeOwnShard {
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
	if err := e.acceptedNativeGenesis(h, binding); err != nil {
		return err
	}
	if _, _, err := e.selectedNativeHistoryParent(h, binding); err != nil {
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
	cursor := e.initialNativeCursor
	if cursor == nil || cursor.Mode != mode || !bytes.Equal(cursor.Binding, identity) || cursor.callback != callback {
		saved, loadErr := e.loadInitialNativeCursor(mode)
		if loadErr != nil {
			return loadErr
		}
		if saved != nil && (saved.Mode != mode || !bytes.Equal(saved.Binding, identity)) {
			saved = nil
		}
		cursor = &initialNativeHistoryCursor{Version: 1, Mode: mode, Binding: identity,
			Next: bytes.Clone(binding.Predecessor), CarriedDigest: make([]byte, e.hasher.Size()),
			First: true, carried: make(map[string]data.BaseExecutionResultHandler), saved: saved, callback: callback}
		e.initialNativeCursor = cursor
	}
	if cursor.Completed {
		return nil
	}
	remaining := h.maxBytes
	hash := bytes.Clone(cursor.Next)
	parent, err := e.readCanonicalStoredHeader(h, hash, &remaining, selectedHistoryRefusal)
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
		if visit != nil {
			if err = visit(parent); err != nil {
				return err
			}
		}
		if verify != nil {
			remaining = h.maxBytes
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
			root, rootErr := e.selectedHistoryRoot(h, parent, hash, binding, cursor.carried, &remaining, selectedHistoryRefusal)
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
			}
			if err = verify(root, false); err != nil {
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
				cursor.PendingCount++
			}
			for target := range cursor.carried {
				if target != string(parent.GetPrevHash()) {
					delete(cursor.carried, target)
				}
			} // only the immediate predecessor's bounded result may stay live
		}
		cursor.ChildHash, cursor.child = hash, parent
		cursor.Next = bytes.Clone(parent.GetPrevHash())
	}
	if e.acceptedNativeGenesis(h, binding) != nil {
		return drwa.ErrFinalityImport
	}
	if _, _, err = e.selectedNativeHistoryParent(h, binding); err != nil {
		return err
	}
	if cursor.saved != nil {
		if bytes.Equal(cursor.Next, cursor.saved.Next) {
			if !sameInitialNativeCursor(cursor, cursor.saved) {
				return drwa.ErrFinalityImport
			}
			cursor.saved = nil
		}
		if cursor.saved != nil {
			advanced = true
			return drwa.ErrInitialHistoryIncomplete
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
	mode uint8, verify func([]byte, bool) error, visit func(data.HeaderHandler) error) error {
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
				return drwa.ErrFinalityImport
			}
			identity, err := e.initialNativeBindingDigest(binding)
			if err != nil || !bytes.Equal(identity, compositeBinding) {
				return drwa.ErrFinalityImport
			}
		}
		if complete {
			if e.history == nil || e.acceptedNativeGenesis(e.history, binding) != nil {
				return drwa.ErrFinalityImport
			}
			_, _, err := e.selectedNativeHistoryParent(e.history, binding)
			return err
		}
		e.initialNativeCursorMu.Lock()
		if !active && e.initialNativeCursor != nil && e.initialNativeCursor.Completed {
			e.initialNativeCursor = nil
		}
		e.initialNativeCursorMu.Unlock()
	}
	for step := 0; step < drwa.NativeInitialHistoryStepsPerInvocation; step++ {
		err := e.resumeInitialNativeHistory(binding, mode, verify, visit)
		if !errors.Is(err, drwa.ErrInitialHistoryIncomplete) {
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
	return drwa.ErrInitialHistoryIncomplete
}

func (e *drwaFinalityEvidence) BeginNativeInitialComposite(binding drwa.NativeInitialPlaneBinding) error {
	if e == nil || e.history == nil {
		return drwa.ErrFinalityImport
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
