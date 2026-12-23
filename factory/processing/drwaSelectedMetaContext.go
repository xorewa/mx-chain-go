package processing

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"

	"github.com/multiversx/mx-chain-core-go/data"
	"github.com/multiversx/mx-chain-go/process"
	"github.com/multiversx/mx-chain-go/process/drwa"
	"github.com/multiversx/mx-chain-go/storage"
	"github.com/multiversx/mx-chain-go/vm"
)

// selectedMetaContextKey is local original-owner metadata. It is not a block
// commitment and cannot substitute for selected native ancestry.
const selectedMetaContextKey = "DRWA/selected-meta-context/1"

type selectedMetaContextRecord struct {
	Block     []byte
	Parent    []byte
	Pre       []byte
	Post      []byte
	Genesis   []byte
	Domain    []byte
	Shard     uint32
	PreNonce  uint64
	PostNonce uint64
	Complete  bool
}

// selectedMetaContextHistory keeps a bounded local cache of exact native
// commit observations. A missing entry requires selected-chain replay.
type selectedMetaContextHistory struct {
	retention *drwaFinalityEvidenceRetention
	maxBytes  int
}

// Error classes of the selected-meta replay (error class rules r1 R-1 and
// §1.2 rule W; r2 §5 step 4): every return is classed at its source.
//   - selectedMetaLocalRecord: a record this node itself keeps (the context
//     records, the replay cursor and checkpoints, its retained meta headers,
//     its nonce index and header store) is unreadable, absent or fails its own
//     check. Node-local: the block fails and the node stops.
//   - selectedMetaConfig: this node's wiring or its per-node read budget
//     (nativeReadBytes) cannot serve the replay. Node-local.
//   - A plain drwa.ErrFinalityImport: a check of hash-authenticated committed
//     header content (deterministic, identical on every honest node).
//   - drwa.NativeWorkPending: the progress stop (resumable, retried).
//
// Both creators keep drwa.ErrFinalityImport for errors.Is.
func selectedMetaLocalRecord(kind string, causes ...error) error {
	return vm.DRWALocalRecordFault("selected-meta "+kind, append([]error{drwa.ErrFinalityImport}, causes...)...)
}

func selectedMetaConfig(kind string, causes ...error) error {
	return vm.DRWAConfigFault("selected-meta "+kind, append([]error{drwa.ErrFinalityImport}, causes...)...)
}

func selectedMetaActivationFault(err error) error {
	return selectedMetaConfig("local activation", err)
}

func (h *selectedMetaContextHistory) auxiliaryBytes(key string) (int, error) {
	if h == nil || h.retention == nil {
		return 0, selectedMetaConfig("context owner")
	}
	raw, err := h.retention.store.Get([]byte(key))
	if errors.Is(err, storage.ErrKeyNotFound) {
		return 0, nil
	}
	if err != nil {
		return 0, selectedMetaLocalRecord("auxiliary record read", err)
	}
	if len(raw) > h.maxBytes {
		return 0, selectedMetaLocalRecord("auxiliary record size")
	}
	return len(raw), nil
}

func (h *selectedMetaContextHistory) load() ([]selectedMetaContextRecord, error) {
	raw, err := h.retention.store.Get([]byte(selectedMetaContextKey))
	if errors.Is(err, storage.ErrKeyNotFound) {
		return nil, nil
	}
	if err != nil {
		return nil, selectedMetaLocalRecord("context record read", err)
	}
	if len(raw) == 0 || len(raw) > h.maxBytes {
		return nil, selectedMetaLocalRecord("context record size")
	}
	other, auxErr := h.auxiliaryBytes(selectedMetaReplayKey)
	if auxErr != nil {
		return nil, auxErr
	}
	if len(raw) > h.maxBytes-other {
		return nil, selectedMetaLocalRecord("context and cursor records over the shared cap")
	}
	var records []selectedMetaContextRecord
	if decodeErr := json.Unmarshal(raw, &records); decodeErr != nil || len(records) > h.maxBytes/64 {
		return nil, selectedMetaLocalRecord("context record decode", decodeErr)
	}
	return records, nil
}

func (h *selectedMetaContextHistory) save(records []selectedMetaContextRecord) error {
	raw, err := json.Marshal(records)
	if err != nil || len(raw) > h.maxBytes {
		return drwa.ErrFinalityImport
	}
	other, err := h.auxiliaryBytes(selectedMetaReplayKey)
	if err != nil {
		// auxiliaryBytes classes its own store read (selectedMetaLocalRecord).
		return err
	}
	if len(raw) > h.maxBytes-other {
		return drwa.ErrFinalityImport
	}
	if err = h.retention.store.Put([]byte(selectedMetaContextKey), raw); err != nil {
		return selectedMetaLocalRecord("context record write", err)
	}
	return nil
}

// fit drops only completed oldest observations. A prepared observation is a
// live commit lease: discarding it could make the corresponding native commit
// impossible to complete. Missing completed observations are safe because a
// cold consumer must authenticate and replay the selected native chain.
func (h *selectedMetaContextHistory) fit(records []selectedMetaContextRecord, available int) ([]selectedMetaContextRecord, error) {
	if available < 0 {
		// This node's other auxiliary record already fills the shared cap.
		return nil, selectedMetaLocalRecord("context records do not fit the shared cap")
	}
	for {
		if len(records) == 0 {
			return records, nil
		}
		raw, err := json.Marshal(records)
		if err != nil {
			return nil, selectedMetaLocalRecord("context record encode", err)
		}
		if len(raw) <= available {
			return records, nil
		}
		drop := -1
		for i := range records {
			if records[i].Complete {
				drop = i
				break
			}
		}
		if drop < 0 {
			// Only prepared leases of this node remain; none may be dropped.
			return nil, selectedMetaLocalRecord("prepared context leases do not fit the shared cap")
		}
		records = append(records[:drop], records[drop+1:]...)
	}
}

// trimForAuxiliary reserves the shared cap for a new replay cursor. The
// caller holds retention.mut, so the context and cursor cannot be observed in
// a transient over-cap combination.
func (h *selectedMetaContextHistory) trimForAuxiliary(auxiliaryBytes int) error {
	if h == nil || h.retention == nil {
		return selectedMetaConfig("context owner")
	}
	if auxiliaryBytes <= 0 || auxiliaryBytes > h.maxBytes {
		// The caller's own record (the replay cursor) does not fit this
		// node's retained-record cap.
		return selectedMetaLocalRecord("auxiliary record over the shared cap")
	}
	records, err := h.load()
	if err != nil {
		return err
	}
	fitted, err := h.fit(records, h.maxBytes-auxiliaryBytes)
	if err != nil {
		return err
	}
	if len(fitted) == 0 {
		err = h.retention.store.Remove([]byte(selectedMetaContextKey))
		if err == nil || errors.Is(err, storage.ErrKeyNotFound) {
			return nil
		}
		return selectedMetaLocalRecord("context record removal", err)
	}
	raw, err := json.Marshal(fitted)
	if err != nil {
		return selectedMetaLocalRecord("context record encode", err)
	}
	if err = h.retention.store.Put([]byte(selectedMetaContextKey), raw); err != nil {
		return selectedMetaLocalRecord("context record write", err)
	}
	return nil
}

func (h *selectedMetaContextHistory) prepare(record selectedMetaContextRecord) error {
	if h == nil || h.retention == nil || h.maxBytes < 2 || record.Complete || !h.valid(record) {
		return drwa.ErrFinalityImport
	}
	h.retention.mut.Lock()
	defer h.retention.mut.Unlock()
	records, err := h.load()
	if err != nil {
		return err
	}
	for i := range records {
		if bytes.Equal(records[i].Block, record.Block) {
			if sameSelectedMetaContext(records[i], record) {
				return nil
			}
			return drwa.ErrFinalityImport
		}
	}
	records = append(records, record)
	other, err := h.auxiliaryBytes(selectedMetaReplayKey)
	if err != nil {
		return err
	}
	records, err = h.fit(records, h.maxBytes-other)
	if err != nil {
		return err
	}
	return h.save(records)
}

func (h *selectedMetaContextHistory) complete(block, parent, post []byte) error {
	if h == nil || h.retention == nil {
		return drwa.ErrFinalityImport
	}
	h.retention.mut.Lock()
	defer h.retention.mut.Unlock()
	records, err := h.load()
	if err != nil {
		return err
	}
	for i := range records {
		if !bytes.Equal(records[i].Block, block) {
			continue
		}
		if !bytes.Equal(records[i].Parent, parent) || !bytes.Equal(records[i].Post, post) {
			return drwa.ErrFinalityImport
		}
		if records[i].Complete {
			return nil
		}
		records[i].Complete = true
		return h.save(records)
	}
	return drwa.ErrFinalityImport
}

func (h *selectedMetaContextHistory) read(block, parent []byte, shard uint32) (selectedMetaContextRecord, error) {
	var none selectedMetaContextRecord
	if h == nil || h.retention == nil {
		return none, drwa.ErrFinalityImport
	}
	h.retention.mut.Lock()
	defer h.retention.mut.Unlock()
	records, err := h.load()
	if err != nil {
		return none, err
	}
	for _, record := range records {
		if bytes.Equal(record.Block, block) {
			if !record.Complete || !bytes.Equal(record.Parent, parent) || record.Shard != shard || !h.valid(record) {
				return none, drwa.ErrFinalityImport
			}
			return record, nil
		}
	}
	return none, storage.ErrKeyNotFound
}

func (h *selectedMetaContextHistory) snapshot() ([]selectedMetaContextRecord, int, error) {
	if h == nil || h.retention == nil {
		return nil, 0, selectedMetaConfig("context owner")
	}
	h.retention.mut.Lock()
	defer h.retention.mut.Unlock()
	records, err := h.load()
	if err != nil {
		return nil, 0, err
	}
	raw, err := json.Marshal(records)
	if err != nil || len(raw) > h.maxBytes {
		return nil, 0, selectedMetaLocalRecord("context record encode", err)
	}
	return records, len(raw), nil
}

func (h *selectedMetaContextHistory) valid(r selectedMetaContextRecord) bool {
	size := h.retention.hashBytes
	return len(r.Block) == size && len(r.Parent) == size && len(r.Pre) == size &&
		len(r.Post) == size && len(r.Genesis) == size && len(r.Domain) != 0 &&
		r.PostNonce >= r.PreNonce && !bytes.Equal(r.Block, r.Parent)
}

func sameSelectedMetaContext(a, b selectedMetaContextRecord) bool {
	return bytes.Equal(a.Block, b.Block) && bytes.Equal(a.Parent, b.Parent) &&
		bytes.Equal(a.Pre, b.Pre) && bytes.Equal(a.Post, b.Post) &&
		bytes.Equal(a.Genesis, b.Genesis) && bytes.Equal(a.Domain, b.Domain) &&
		a.Shard == b.Shard && a.PreNonce == b.PreNonce && a.PostNonce == b.PostNonce
}

func (e *drwaFinalityEvidence) SelectedMetaContextActive(header data.ShardHeaderHandler) bool {
	return e != nil && e.selectedMeta != nil && e.history != nil && header != nil &&
		header.GetShardID() == e.history.shard
}

func (e *drwaFinalityEvidence) CaptureValidatedMetaContext(header data.ShardHeaderHandler, blockHash, preHash []byte, preNonce uint64) error {
	if header == nil {
		return drwa.ErrFinalityImport
	}
	if e == nil || e.history == nil {
		return e.nativeHistoryUnbound("selected-meta capture")
	}
	if e.selectedMeta == nil {
		return selectedMetaConfig("capture owner")
	}
	if header.GetShardID() != e.history.shard || len(preHash) != e.hasher.Size() ||
		len(blockHash) != e.hasher.Size() || len(header.GetPrevHash()) != e.hasher.Size() {
		return fmt.Errorf("%w: selected meta capture tuple pre=%d block=%d parent=%d", drwa.ErrFinalityImport,
			len(preHash), len(blockHash), len(header.GetPrevHash()))
	}
	raw, err := e.marshaller.Marshal(header)
	if err != nil {
		return errors.Join(drwa.ErrFinalityImport, err)
	}
	if !bytes.Equal(e.hasher.Compute(string(raw)), blockHash) {
		return fmt.Errorf("%w: selected meta capture hash", drwa.ErrFinalityImport)
	}
	e.selectedMetaMu.Lock()
	defer e.selectedMetaMu.Unlock()
	if e.selectedMetaPending == nil {
		e.selectedMetaPending = make(map[string]selectedMetaContextRecord)
	}
	candidate := selectedMetaContextRecord{
		Block: bytes.Clone(blockHash), Parent: bytes.Clone(header.GetPrevHash()),
		Pre: bytes.Clone(preHash), PreNonce: preNonce, Shard: header.GetShardID(),
	}
	if old, exists := e.selectedMetaPending[string(blockHash)]; exists {
		if !bytes.Equal(old.Parent, candidate.Parent) || !bytes.Equal(old.Pre, candidate.Pre) ||
			old.PreNonce != candidate.PreNonce || old.Shard != candidate.Shard {
			return drwa.ErrFinalityImport
		}
		return nil
	}
	// Failed candidates cannot retain an unbounded in-memory lease. Losing a
	// lease makes its later prepare fail closed; it never substitutes a tip.
	leaseBytes := len(candidate.Block) + len(candidate.Parent) + len(candidate.Pre) + 8
	if leaseBytes > e.selectedMeta.maxBytes {
		return drwa.ErrFinalityImport
	}
	if len(e.selectedMetaPending) >= e.selectedMeta.maxBytes/leaseBytes {
		clear(e.selectedMetaPending)
	}
	e.selectedMetaPending[string(blockHash)] = candidate
	return nil
}

func (e *drwaFinalityEvidence) PrepareSelectedMetaContext(header data.ShardHeaderHandler, blockHash, preHash []byte, preNonce uint64,
	postHash []byte, postNonce uint64) error {
	if e == nil || e.history == nil {
		return e.nativeHistoryUnbound("selected-meta prepare")
	}
	if e.selectedMeta == nil {
		return selectedMetaConfig("prepare owner")
	}
	if header == nil || len(postHash) != e.hasher.Size() {
		return drwa.ErrFinalityImport
	}
	binding, err := e.selectedMetaBinding(blockHash)
	if err != nil {
		return err
	}
	selectedPre, selectedNonce, err := e.selectedMetaPredecessor(binding)
	if err != nil {
		return err
	}
	e.selectedMetaMu.Lock()
	defer e.selectedMetaMu.Unlock()
	record, ok := e.selectedMetaPending[string(blockHash)]
	if !ok || record.Shard != header.GetShardID() || !bytes.Equal(record.Parent, header.GetPrevHash()) ||
		!bytes.Equal(record.Pre, preHash) || record.PreNonce != preNonce ||
		postNonce < record.PreNonce || !bytes.Equal(record.Pre, selectedPre) ||
		record.PreNonce != selectedNonce || !bytes.Equal(record.Parent, binding.Predecessor) {
		return drwa.ErrFinalityImport
	}
	identity := e.history.deployment()
	if identity == nil {
		return e.history.deploymentFault()
	}
	if len(identity.GenesisHash()) != e.hasher.Size() || len(identity.Domain()) == 0 {
		return drwa.ErrFinalityImport
	}
	record.Post, record.PostNonce = bytes.Clone(postHash), postNonce
	record.Genesis, record.Domain = bytes.Clone(identity.GenesisHash()), bytes.Clone(identity.Domain())
	if err := e.selectedMeta.prepare(record); err != nil {
		return err
	}
	e.selectedMetaPending[string(blockHash)] = record
	return nil
}

func (e *drwaFinalityEvidence) CompleteSelectedMetaContext(header data.ShardHeaderHandler, blockHash, postHash []byte, postNonce uint64) error {
	if e == nil || e.selectedMeta == nil || header == nil {
		return drwa.ErrFinalityImport
	}
	e.selectedMetaMu.Lock()
	defer e.selectedMetaMu.Unlock()
	record, ok := e.selectedMetaPending[string(blockHash)]
	if !ok || record.Shard != header.GetShardID() || !bytes.Equal(record.Parent, header.GetPrevHash()) ||
		!bytes.Equal(record.Post, postHash) || record.PostNonce != postNonce {
		return drwa.ErrFinalityImport
	}
	if err := e.selectedMeta.complete(blockHash, header.GetPrevHash(), postHash); err != nil {
		return err
	}
	delete(e.selectedMetaPending, string(blockHash))
	return nil
}

var _ process.DRWASelectedMetaContextHandler = (*drwaFinalityEvidence)(nil)
