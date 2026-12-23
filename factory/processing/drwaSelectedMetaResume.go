package processing

import (
	"bytes"
	"encoding/hex"
	"encoding/json"
	"errors"
	"math"
	"reflect"

	"github.com/multiversx/mx-chain-core-go/core"
	"github.com/multiversx/mx-chain-core-go/core/check"
	"github.com/multiversx/mx-chain-core-go/data"
	"github.com/multiversx/mx-chain-go/dataRetriever"
	"github.com/multiversx/mx-chain-go/process"
	"github.com/multiversx/mx-chain-go/process/drwa"
	"github.com/multiversx/mx-chain-go/storage"
	"github.com/multiversx/mx-chain-go/vm"
)

const selectedMetaReplayKey = "DRWA/selected-meta-replay/1"

// This is a non-authoritative cursor. On a cold reopen its entire prefix is
// replayed from genesis, in bounded reads, before the cursor may be used.
type selectedMetaReplayCursor struct {
	Version    uint32
	Shard      uint32
	Genesis    []byte
	Domain     []byte
	Target     []byte
	Root       []byte
	Executing  []byte
	ShardHash  []byte
	ShardNonce uint64
	MetaHash   []byte
	MetaNonce  uint64
	Completed  map[string]map[string]bool
	// Version 2 stores a fixed-size commitment to completion bits. The
	// authenticated prefix is replayed on reopen before this is trusted.
	CompletionDigest []byte `json:",omitempty"`
	Digest           []byte

	metaHeader data.MetaHeaderHandler    `json:"-"`
	saved      *selectedMetaReplayCursor `json:"-"`
}

func (e *drwaFinalityEvidence) replayDigest(cursor *selectedMetaReplayCursor) ([]byte, error) {
	copy := *cursor
	copy.Digest, copy.metaHeader, copy.saved = nil, nil, nil
	if copy.Version == 2 {
		copy.Completed = nil
	}
	raw, err := json.Marshal(&copy)
	if err != nil || len(raw) > e.selectedMeta.maxBytes {
		// This node's own cursor record does not encode within its cap.
		return nil, selectedMetaLocalRecord("replay cursor digest", err)
	}
	return e.hasher.Compute(string(raw)), nil
}

func (e *drwaFinalityEvidence) loadReplayCursor() (*selectedMetaReplayCursor, error) {
	// Restart: this is the startup resume of this node's own cursor. Every
	// failure is this node's record (error class rules r1 R-1 (1)).
	raw, err := e.selectedMeta.retention.store.Get([]byte(selectedMetaReplayKey))
	if errors.Is(err, storage.ErrKeyNotFound) {
		return nil, nil
	}
	if err != nil {
		return nil, selectedMetaLocalRecord("replay cursor read", err)
	}
	if len(raw) == 0 || len(raw) > e.selectedMeta.maxBytes {
		return nil, selectedMetaLocalRecord("replay cursor size")
	}
	other, auxErr := e.selectedMeta.auxiliaryBytes(selectedMetaContextKey)
	if auxErr != nil {
		return nil, auxErr
	}
	if len(raw) > e.selectedMeta.maxBytes-other {
		return nil, selectedMetaLocalRecord("replay cursor and context records over the shared cap")
	}
	var saved selectedMetaReplayCursor
	if err := json.Unmarshal(raw, &saved); err != nil {
		return nil, selectedMetaLocalRecord("replay cursor decode", err)
	}
	if (saved.Version != 1 && saved.Version != 2) ||
		len(saved.Digest) != e.hasher.Size() ||
		(saved.Version == 2 && (len(saved.CompletionDigest) != e.hasher.Size() || len(saved.Completed) != 0)) {
		return nil, selectedMetaLocalRecord("replay cursor decode")
	}
	digest, digestErr := e.replayDigest(&saved)
	if digestErr != nil {
		return nil, digestErr
	}
	if !bytes.Equal(digest, saved.Digest) {
		return nil, selectedMetaLocalRecord("replay cursor digest mismatch")
	}
	return &saved, nil
}

func (e *drwaFinalityEvidence) saveReplayCursor(cursor *selectedMetaReplayCursor) error {
	if cursor.Version == 1 && len(cursor.Completed) > 8 && len(cursor.CompletionDigest) == e.hasher.Size() {
		cursor.Version = 2
	}
	digest, err := e.replayDigest(cursor)
	if err != nil && cursor.Version == 1 && len(cursor.CompletionDigest) == e.hasher.Size() {
		// A long sequence of partial meta completions must not turn the
		// fixed auxiliary-record ceiling into an anchor-lag cutoff.
		cursor.Version = 2
		digest, err = e.replayDigest(cursor)
	}
	if err != nil {
		return err
	}
	copy := *cursor
	copy.Digest, copy.metaHeader, copy.saved = digest, nil, nil
	if copy.Version == 2 {
		copy.Completed = nil
	}
	raw, err := json.Marshal(&copy)
	if err != nil || len(raw) > e.selectedMeta.maxBytes {
		return selectedMetaLocalRecord("replay cursor encode", err)
	}
	if err = e.selectedMeta.trimForAuxiliary(len(raw)); err != nil {
		return err
	}
	if err = e.selectedMeta.retention.store.Put([]byte(selectedMetaReplayKey), raw); err != nil {
		return selectedMetaLocalRecord("replay cursor write", err)
	}
	return nil
}

func sameReplayCursor(a, b *selectedMetaReplayCursor) bool {
	if a == nil || b == nil {
		return false
	}
	if b.Version == 2 && a.Version == 1 {
		a.Version = 2
	}
	if a.Version == 2 {
		return b.Version == 2 && bytes.Equal(a.CompletionDigest, b.CompletionDigest) &&
			sameReplayCursorFields(a, b)
	}
	left, errA := json.Marshal(a.Completed)
	right, errB := json.Marshal(b.Completed)
	return errA == nil && errB == nil && bytes.Equal(left, right) && sameReplayCursorFields(a, b)
}

func sameReplayCursorFields(a, b *selectedMetaReplayCursor) bool {
	return a.Version == b.Version && a.Shard == b.Shard &&
		bytes.Equal(a.Genesis, b.Genesis) && bytes.Equal(a.Domain, b.Domain) &&
		bytes.Equal(a.Target, b.Target) && bytes.Equal(a.Root, b.Root) &&
		bytes.Equal(a.Executing, b.Executing) && bytes.Equal(a.ShardHash, b.ShardHash) &&
		a.ShardNonce == b.ShardNonce && bytes.Equal(a.MetaHash, b.MetaHash) &&
		a.MetaNonce == b.MetaNonce
}

// resumeSelectedMetaPredecessor advances at most one selected shard block
// per invocation. A caller can retry after an incomplete refusal. Every
// invocation pays its own AggregateBytes allowance; it never publishes P
// until the selected parent and all earlier blocks have been replayed.
func (e *drwaFinalityEvidence) resumeSelectedMetaPredecessor(binding drwa.NativeInitialPlaneBinding) ([]byte, uint64, error) {
	if e == nil || e.history == nil || e.selectedMeta == nil {
		return nil, 0, selectedMetaConfig("replay owner")
	}
	if binding.Shard != e.history.shard {
		// Both callers build the binding from this node's own shard
		// (process/drwa nativeInitialCandidate: SelfShardID; selectedMetaBinding:
		// history.shard): another shard is this node's wiring.
		return nil, 0, selectedMetaConfig("replay shard")
	}
	e.selectedMetaReplayMu.Lock()
	defer e.selectedMetaReplayMu.Unlock()
	h := e.history
	if err := e.selectedMetaAcceptedGenesis(h, binding); err != nil {
		return nil, 0, err
	}
	parent, resultBytes, err := e.readSelectedNativeHistoryParent(h, binding, selectedHistoryHolder)
	if err != nil {
		return nil, 0, err
	}
	remaining := h.nativeReadBytes() - resultBytes
	if remaining <= 0 {
		return nil, 0, selectedMetaConfig("replay read budget")
	}
	identity := h.deployment()
	if identity == nil {
		return nil, 0, selectedMetaConfig("deployment identity")
	}
	if len(identity.Header())+len(identity.GenesisHash()) >= remaining {
		return nil, 0, selectedMetaConfig("replay read budget")
	}
	genesisMeta, decodeErr := process.UnmarshalMetaHeader(e.marshaller, identity.Header())
	if decodeErr != nil || check.IfNil(genesisMeta) || genesisMeta.GetShardID() != core.MetachainShardId ||
		!bytes.Equal(e.hasher.Compute(string(identity.Header())), identity.GenesisHash()) {
		// This node's startup identity record, already bound by the plane
		// (process/drwa bindInitialDeployment) before the replay is reached.
		return nil, 0, selectedMetaConfig("deployment identity genesis", decodeErr)
	}
	remaining -= len(identity.Header()) + len(identity.GenesisHash())
	records, recordBytes, err := e.selectedMeta.snapshot()
	if err != nil {
		return nil, 0, err
	}
	if recordBytes >= remaining {
		return nil, 0, selectedMetaConfig("replay read budget")
	}
	remaining -= recordBytes
	recordByBlock := make(map[string]selectedMetaContextRecord, len(records))
	for _, record := range records {
		if !e.selectedMeta.valid(record) || recordByBlock[string(record.Block)].Block != nil {
			return nil, 0, selectedMetaLocalRecord("context record")
		}
		recordByBlock[string(record.Block)] = record
	}
	cursor := e.selectedMetaReplay
	if cursor == nil || !bytes.Equal(cursor.Target, binding.Predecessor) ||
		!bytes.Equal(cursor.Root, binding.Root) || !bytes.Equal(cursor.Executing, binding.Executing) {
		e.selectedMeta.retention.mut.Lock()
		saved, loadErr := e.loadReplayCursor()
		e.selectedMeta.retention.mut.Unlock()
		if loadErr != nil {
			return nil, 0, loadErr
		}
		if saved != nil {
			encoded, encodeErr := json.Marshal(saved)
			if encodeErr != nil {
				return nil, 0, selectedMetaLocalRecord("replay cursor encode", encodeErr)
			}
			if len(encoded) >= remaining {
				return nil, 0, selectedMetaConfig("replay read budget")
			}
			remaining -= len(encoded)
		}
		if saved != nil && (saved.Shard != binding.Shard || !bytes.Equal(saved.Genesis, binding.GenesisHash) ||
			!bytes.Equal(saved.Domain, binding.Domain)) {
			return nil, 0, selectedMetaLocalRecord("saved replay cursor identity")
		}
		if saved != nil && (!bytes.Equal(saved.Target, binding.Predecessor) ||
			!bytes.Equal(saved.Root, binding.Root) || !bytes.Equal(saved.Executing, binding.Executing)) {
			// A new selected parent discards branch-local progress. The new
			// path extends this node's checkpoint or replays from genesis.
			saved = nil
		}
		extension, extensionErr := e.selectedMetaExtensionStart(binding, parent, genesisMeta, identity.GenesisHash())
		if extensionErr != nil {
			return nil, 0, extensionErr
		}
		if extension != nil {
			// Option (a): the checkpoint is this node's own completed replay
			// on the selected chain of this target; it supersedes the saved
			// in-progress record, which is not replayed.
			cursor = extension
		} else {
			cursor = &selectedMetaReplayCursor{Version: 1, Shard: binding.Shard,
				Genesis: bytes.Clone(binding.GenesisHash), Domain: bytes.Clone(binding.Domain),
				Target: bytes.Clone(binding.Predecessor), Root: bytes.Clone(binding.Root),
				Executing: bytes.Clone(binding.Executing), ShardHash: bytes.Clone(h.genesisHash),
				ShardNonce: h.genesisNonce, MetaHash: bytes.Clone(identity.GenesisHash()),
				MetaNonce: genesisMeta.GetNonce(), Completed: make(map[string]map[string]bool),
				CompletionDigest: make([]byte, e.hasher.Size()),
				metaHeader:       genesisMeta, saved: saved}
		}
		e.selectedMetaReplay = cursor
	}
	if cursor.saved != nil && cursor.ShardNonce == cursor.saved.ShardNonce {
		if !sameReplayCursor(cursor, cursor.saved) {
			return nil, 0, selectedMetaLocalRecord("saved replay cursor mismatch")
		}
		cursor.saved = nil
	}
	if cursor.ShardNonce > parent.GetNonce() {
		// This node's cursor for this exact target is ahead of its parent.
		return nil, 0, selectedMetaLocalRecord("replay cursor ahead of the selected parent")
	}
	if cursor.ShardNonce == parent.GetNonce() {
		if cursor.saved != nil || !bytes.Equal(cursor.ShardHash, binding.Predecessor) {
			return nil, 0, selectedMetaLocalRecord("replay cursor at the selected parent")
		}
		return e.finishSelectedMetaReplay(cursor)
	}
	if remaining <= 2*e.hasher.Size() {
		return nil, 0, selectedMetaConfig("replay read budget")
	}
	// The nonce index is the current selected-chain membership check. Each
	// exact header is independently hash-checked by the native reader. The
	// index and the header store are this node's own records: a read fault,
	// or an index that names another record than the cursor or does not link
	// (on the committed chain index[N+1].PrevHash is index[N]), is node-local.
	indexUnit := dataRetriever.GetHdrNonceHashDataUnit(h.shard)
	current, err := e.storage.Get(indexUnit, h.nonce.ToByteSlice(cursor.ShardNonce))
	if err != nil {
		return nil, 0, selectedMetaLocalRecord("nonce index read", err)
	}
	if len(current) != e.hasher.Size() || !bytes.Equal(current, cursor.ShardHash) {
		return nil, 0, selectedMetaLocalRecord("nonce index names another record than the cursor")
	}
	remaining -= len(current)
	nextHash, err := e.storage.Get(indexUnit, h.nonce.ToByteSlice(cursor.ShardNonce+1))
	if err != nil {
		return nil, 0, selectedMetaLocalRecord("nonce index read", err)
	}
	if len(nextHash) != e.hasher.Size() {
		return nil, 0, selectedMetaLocalRecord("nonce index record")
	}
	if remaining <= len(nextHash) {
		return nil, 0, selectedMetaConfig("replay read budget")
	}
	remaining -= len(nextHash)
	next, err := e.readReplayStoredHeader(h, nextHash, &remaining)
	if err != nil {
		return nil, 0, err
	}
	if next.GetNonce() != cursor.ShardNonce+1 || !bytes.Equal(next.GetPrevHash(), cursor.ShardHash) {
		return nil, 0, selectedMetaLocalRecord("nonce index does not link")
	}
	// Content of the hash-authenticated committed header: deterministic.
	if cursor.ShardNonce == h.genesisNonce && h.validator.IsHeaderConstructionValid(next, h.chain.GetGenesisHeader()) != nil {
		return nil, 0, drwa.ErrFinalityImport
	}
	if cursor.ShardNonce != h.genesisNonce {
		prior, priorErr := e.readReplayStoredHeader(h, cursor.ShardHash, &remaining)
		if priorErr != nil {
			return nil, 0, priorErr
		}
		if h.validator.IsHeaderConstructionValid(next, prior) != nil {
			return nil, 0, drwa.ErrFinalityImport
		}
	}
	shard, ok := next.(data.ShardHeaderHandler)
	if !ok || check.IfNil(shard) || h.integrity.Verify(next) != nil {
		return nil, 0, drwa.ErrFinalityImport
	}
	nextCursor := cursor
	if cursor.Version == 1 {
		nextCursor = cloneSelectedMetaReplayCursor(cursor)
	}
	if err = e.advanceReplayBlock(nextCursor, shard, nextHash, recordByBlock, &remaining); err != nil {
		if cursor.Version == 2 {
			e.selectedMetaReplay = nil
		}
		return nil, 0, err
	}
	*cursor = *nextCursor
	cursor.ShardHash, cursor.ShardNonce = bytes.Clone(nextHash), next.GetNonce()
	if cursor.saved != nil && cursor.ShardNonce == cursor.saved.ShardNonce {
		if !sameReplayCursor(cursor, cursor.saved) {
			e.selectedMetaReplay = nil
			return nil, 0, selectedMetaLocalRecord("saved replay cursor mismatch")
		}
		cursor.saved = nil
	}
	// Detached reads: the same observations passed above in this invocation.
	_, selected, root := h.chain.GetLastExecutedBlockHeaderAndInfo()
	if !bytes.Equal(selected, binding.Predecessor) || !bytes.Equal(root, binding.Root) {
		return nil, 0, vm.DRWAContextChanged(drwa.ErrFinalityImport)
	}
	if err = e.acceptedNativeGenesisPreservingErrors(h, binding); err != nil {
		return nil, 0, vm.DRWAKeepClass(err, vm.DRWAContextChanged(drwa.ErrFinalityImport))
	}
	if cursor.saved == nil {
		e.selectedMeta.retention.mut.Lock()
		err = e.saveReplayCursor(cursor)
		e.selectedMeta.retention.mut.Unlock()
		if err != nil {
			e.selectedMetaReplay = nil
			// This node's cursor checkpoint (classified at its source).
			return nil, 0, err
		}
	}
	if bytes.Equal(cursor.ShardHash, binding.Predecessor) && cursor.saved == nil {
		return e.finishSelectedMetaReplay(cursor)
	}
	// One block advanced and the replay has not reached the selected
	// predecessor on this node: pending, node-local, retried, never latched.
	e.logSelectedMetaPending(binding, cursor)
	return nil, 0, drwa.NativeWorkPending(drwa.ErrInitialHistoryIncomplete)
}

// selectedMetaAcceptedGenesis is the accepted-genesis check of the replay.
// Every input is this node's: the binding's domain, genesis hash and root are
// bound to this node's startup identity before the replay is reached
// (process/drwa bindInitialDeployment and nativeInitialCandidate on the plane,
// selectedMetaBinding on the commit path), and the identity, chain ID and
// genesis header are this node's wiring. A failure is node-local; a pending
// or node-local cause (the persisted registry readiness) keeps its class.
func (e *drwaFinalityEvidence) selectedMetaAcceptedGenesis(h *nativeAcceptedHistory, binding drwa.NativeInitialPlaneBinding) error {
	if err := e.acceptedNativeGenesisPreservingErrors(h, binding); err != nil {
		return vm.DRWAKeepClass(err, selectedMetaConfig("accepted genesis", err))
	}
	return nil
}

// readReplayStoredHeader reads one selected shard header from this node's
// header store and nonce index in the selectedHistoryHolder mode: a store
// fault, stored bytes that are not the committed record and a nonce index
// naming another record are node-local; a decode, shard or encoding refusal
// of the hash-authenticated bytes is deterministic. The per-node replay
// budget (nativeReadBytes) is charged after the read, so a header over it is
// this node's budget (DRWAConfigFault), never a content refusal. A failed
// read leaves remaining unchanged, as the native reader does.
func (e *drwaFinalityEvidence) readReplayStoredHeader(h *nativeAcceptedHistory, hash []byte, remaining *int) (data.HeaderHandler, error) {
	probe := math.MaxInt
	header, err := e.readCanonicalStoredHeader(h, hash, &probe, selectedHistoryHolder)
	if err != nil {
		return nil, err
	}
	consumed := math.MaxInt - probe
	if consumed > *remaining {
		return nil, selectedMetaConfig("replay read budget")
	}
	*remaining -= consumed
	return header, nil
}

func (e *drwaFinalityEvidence) finishSelectedMetaReplay(cursor *selectedMetaReplayCursor) ([]byte, uint64, error) {
	// The in-progress record is done. The completed replay is kept as this
	// node's forward checkpoint (option (a), R-2): the next target extends it
	// from this shard nonce instead of replaying from genesis.
	e.selectedMeta.retention.mut.Lock()
	err := e.selectedMeta.retention.store.Remove([]byte(selectedMetaReplayKey))
	e.selectedMeta.retention.mut.Unlock()
	if err != nil && !errors.Is(err, storage.ErrKeyNotFound) {
		return nil, 0, selectedMetaLocalRecord("replay cursor removal", err)
	}
	if err = e.keepSelectedMetaCheckpoint(cursor); err != nil {
		e.selectedMetaReplay = nil
		return nil, 0, err
	}
	e.selectedMetaReplay = nil
	e.selectedMetaNeedsResume = false
	return bytes.Clone(cursor.MetaHash), cursor.MetaNonce, nil
}

func cloneSelectedMetaReplayCursor(cursor *selectedMetaReplayCursor) *selectedMetaReplayCursor {
	copy := *cursor
	copy.CompletionDigest = bytes.Clone(cursor.CompletionDigest)
	copy.Completed = make(map[string]map[string]bool, len(cursor.Completed))
	for meta, blocks := range cursor.Completed {
		state := make(map[string]bool, len(blocks))
		for hash, complete := range blocks {
			state[hash] = complete
		}
		copy.Completed[meta] = state
	}
	return &copy
}

func (e *drwaFinalityEvidence) updateCompletionDigest(cursor *selectedMetaReplayCursor,
	metaKey, miniKey string, complete bool) {
	if len(cursor.CompletionDigest) != e.hasher.Size() {
		cursor.CompletionDigest = make([]byte, e.hasher.Size())
	}
	value := byte('0')
	if complete {
		value = '1'
	}
	item := e.hasher.Compute(metaKey + "/" + miniKey + "/" + string(value))
	for i := range cursor.CompletionDigest {
		cursor.CompletionDigest[i] ^= item[i]
	}
}

func (e *drwaFinalityEvidence) advanceReplayBlock(cursor *selectedMetaReplayCursor, shard data.ShardHeaderHandler,
	blockHash []byte, records map[string]selectedMetaContextRecord, remaining *int) error {
	pre, preNonce := bytes.Clone(cursor.MetaHash), cursor.MetaNonce
	included := make(map[string]data.MiniBlockHeaderHandler)
	// The shard header is hash-authenticated committed data (its caller,
	// resumeSelectedMetaPredecessor, read it through readReplayStoredHeader):
	// its own content checks are deterministic.
	for _, mb := range shard.GetMiniBlockHeaderHandlers() {
		if mb == nil || (reflect.ValueOf(mb).Kind() == reflect.Ptr && reflect.ValueOf(mb).IsNil()) ||
			len(mb.GetHash()) != e.hasher.Size() {
			return drwa.ErrFinalityImport
		}
		included[string(mb.GetHash())] = mb
	}
	previous := cursor.metaHeader
	firstPartial := false
	for _, ref := range shard.GetMetaBlockHashes() {
		if len(ref) != e.hasher.Size() {
			return drwa.ErrFinalityImport
		}
		if *remaining <= len(ref) {
			return selectedMetaConfig("replay read budget")
		}
		raw, readErr := e.RetainedMetaHeader(ref)
		if readErr != nil {
			// This node's retained meta history (a miss, a store fault or a
			// revoked window).
			return selectedMetaLocalRecord("retained meta header read", readErr)
		}
		if len(raw) == 0 || !bytes.Equal(e.hasher.Compute(string(raw)), ref) {
			return selectedMetaLocalRecord("retained meta header bytes")
		}
		if len(raw) > *remaining-len(ref) {
			return selectedMetaConfig("replay read budget")
		}
		*remaining -= len(ref) + len(raw)
		// The meta header is hash-authenticated (ref from the committed shard
		// header): decode, link and integrity refusals are deterministic.
		meta, decodeErr := process.UnmarshalMetaHeader(e.marshaller, raw)
		if decodeErr != nil || check.IfNil(meta) || meta.GetShardID() != core.MetachainShardId ||
			e.history.validator.IsHeaderConstructionValid(meta, previous) != nil ||
			e.history.integrity.Verify(meta) != nil {
			return drwa.ErrFinalityImport
		}
		cross := meta.GetMiniBlockHeadersWithDst(shard.GetShardID())
		metaKey := hex.EncodeToString(ref)
		state := cursor.Completed[metaKey]
		if state == nil {
			state = make(map[string]bool, len(cross))
			cursor.Completed[metaKey] = state
		}
		full := true
		for hash := range cross {
			miniKey := hex.EncodeToString([]byte(hash))
			if mb, present := included[hash]; present {
				complete := shard.IsHeaderV3() || mb.IsFinal()
				if prior, found := state[miniKey]; !found || prior != complete {
					if found {
						e.updateCompletionDigest(cursor, metaKey, miniKey, prior)
					}
					e.updateCompletionDigest(cursor, metaKey, miniKey, complete)
				}
				state[miniKey] = complete
			}
			if !state[miniKey] {
				full = false
			}
		}
		if !full {
			firstPartial = true
		}
		if full && !firstPartial && meta.GetNonce() > cursor.MetaNonce {
			cursor.MetaHash, cursor.MetaNonce, cursor.metaHeader = bytes.Clone(ref), meta.GetNonce(), meta
			for miniKey, complete := range state {
				e.updateCompletionDigest(cursor, metaKey, miniKey, complete)
			}
			delete(cursor.Completed, metaKey)
		}
		previous = meta
	}
	if shard.IsHeaderV3() && e.history.localActivation != nil {
		active, err := e.history.localActivation(shard.GetEpoch(), shard.GetRound())
		if err != nil {
			// This node's DRWA configuration candidate cannot evaluate the
			// activation of the committed block.
			return selectedMetaActivationFault(err)
		}
		if active {
			record, found := records[string(blockHash)]
			if found && (!record.Complete || !bytes.Equal(record.Parent, shard.GetPrevHash()) ||
				record.Shard != shard.GetShardID() || !bytes.Equal(record.Pre, pre) || record.PreNonce != preNonce ||
				!bytes.Equal(record.Post, cursor.MetaHash) || record.PostNonce != cursor.MetaNonce ||
				!bytes.Equal(record.Genesis, cursor.Genesis) || !bytes.Equal(record.Domain, cursor.Domain)) {
				// The context record is this node's own commit observation,
				// not a block commitment: a disagreement is this node's record.
				return selectedMetaLocalRecord("context record disagrees with the replay")
			}
		}
	}
	return nil
}
