package processing

import (
	"bytes"
	"encoding/hex"
	"encoding/json"
	"errors"
	"reflect"

	"github.com/multiversx/mx-chain-core-go/core"
	"github.com/multiversx/mx-chain-core-go/core/check"
	"github.com/multiversx/mx-chain-core-go/data"
	"github.com/multiversx/mx-chain-go/dataRetriever"
	"github.com/multiversx/mx-chain-go/process"
	"github.com/multiversx/mx-chain-go/process/drwa"
	"github.com/multiversx/mx-chain-go/storage"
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
		return nil, drwa.ErrFinalityImport
	}
	return e.hasher.Compute(string(raw)), nil
}

func (e *drwaFinalityEvidence) loadReplayCursor() (*selectedMetaReplayCursor, error) {
	raw, err := e.selectedMeta.retention.store.Get([]byte(selectedMetaReplayKey))
	if errors.Is(err, storage.ErrKeyNotFound) {
		return nil, nil
	}
	if err != nil || len(raw) == 0 || len(raw) > e.selectedMeta.maxBytes {
		return nil, drwa.ErrFinalityImport
	}
	other, err := e.selectedMeta.auxiliaryBytes(selectedMetaContextKey)
	if err != nil || len(raw) > e.selectedMeta.maxBytes-other {
		return nil, drwa.ErrFinalityImport
	}
	var saved selectedMetaReplayCursor
	if json.Unmarshal(raw, &saved) != nil || (saved.Version != 1 && saved.Version != 2) ||
		len(saved.Digest) != e.hasher.Size() ||
		(saved.Version == 2 && (len(saved.CompletionDigest) != e.hasher.Size() || len(saved.Completed) != 0)) {
		return nil, drwa.ErrFinalityImport
	}
	digest, err := e.replayDigest(&saved)
	if err != nil || !bytes.Equal(digest, saved.Digest) {
		return nil, drwa.ErrFinalityImport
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
		return drwa.ErrFinalityImport
	}
	if err = e.selectedMeta.trimForAuxiliary(len(raw)); err != nil {
		return err
	}
	return e.selectedMeta.retention.store.Put([]byte(selectedMetaReplayKey), raw)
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
	if e == nil || e.history == nil || e.selectedMeta == nil || binding.Shard != e.history.shard {
		return nil, 0, drwa.ErrFinalityImport
	}
	e.selectedMetaReplayMu.Lock()
	defer e.selectedMetaReplayMu.Unlock()
	h := e.history
	if e.acceptedNativeGenesis(h, binding) != nil {
		return nil, 0, drwa.ErrFinalityImport
	}
	parent, resultBytes, err := e.selectedNativeHistoryParent(h, binding)
	if err != nil {
		return nil, 0, err
	}
	remaining := h.maxBytes - resultBytes
	if remaining <= 0 {
		return nil, 0, drwa.ErrFinalityImport
	}
	identity := h.deployment()
	if identity == nil || len(identity.Header())+len(identity.GenesisHash()) >= remaining {
		return nil, 0, drwa.ErrFinalityImport
	}
	genesisMeta, err := process.UnmarshalMetaHeader(e.marshaller, identity.Header())
	if err != nil || check.IfNil(genesisMeta) || genesisMeta.GetShardID() != core.MetachainShardId ||
		!bytes.Equal(e.hasher.Compute(string(identity.Header())), identity.GenesisHash()) {
		return nil, 0, drwa.ErrFinalityImport
	}
	remaining -= len(identity.Header()) + len(identity.GenesisHash())
	records, recordBytes, err := e.selectedMeta.snapshot()
	if err != nil || recordBytes >= remaining {
		return nil, 0, drwa.ErrFinalityImport
	}
	remaining -= recordBytes
	recordByBlock := make(map[string]selectedMetaContextRecord, len(records))
	for _, record := range records {
		if !e.selectedMeta.valid(record) || recordByBlock[string(record.Block)].Block != nil {
			return nil, 0, drwa.ErrFinalityImport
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
			if encodeErr != nil || len(encoded) >= remaining {
				return nil, 0, drwa.ErrFinalityImport
			}
			remaining -= len(encoded)
		}
		if saved != nil && (saved.Shard != binding.Shard || !bytes.Equal(saved.Genesis, binding.GenesisHash) ||
			!bytes.Equal(saved.Domain, binding.Domain)) {
			return nil, 0, drwa.ErrFinalityImport
		}
		if saved != nil && (!bytes.Equal(saved.Target, binding.Predecessor) ||
			!bytes.Equal(saved.Root, binding.Root) || !bytes.Equal(saved.Executing, binding.Executing)) {
			// A new selected parent discards branch-local progress. The new
			// path must be replayed from the authenticated genesis.
			saved = nil
		}
		cursor = &selectedMetaReplayCursor{Version: 1, Shard: binding.Shard,
			Genesis: bytes.Clone(binding.GenesisHash), Domain: bytes.Clone(binding.Domain),
			Target: bytes.Clone(binding.Predecessor), Root: bytes.Clone(binding.Root),
			Executing: bytes.Clone(binding.Executing), ShardHash: bytes.Clone(h.genesisHash),
			ShardNonce: h.genesisNonce, MetaHash: bytes.Clone(identity.GenesisHash()),
			MetaNonce: genesisMeta.GetNonce(), Completed: make(map[string]map[string]bool),
			CompletionDigest: make([]byte, e.hasher.Size()),
			metaHeader:       genesisMeta, saved: saved}
		e.selectedMetaReplay = cursor
	}
	if cursor.saved != nil && cursor.ShardNonce == cursor.saved.ShardNonce {
		if !sameReplayCursor(cursor, cursor.saved) {
			return nil, 0, drwa.ErrFinalityImport
		}
		cursor.saved = nil
	}
	if cursor.ShardNonce > parent.GetNonce() {
		return nil, 0, drwa.ErrFinalityImport
	}
	if cursor.ShardNonce == parent.GetNonce() {
		if cursor.saved != nil || !bytes.Equal(cursor.ShardHash, binding.Predecessor) {
			return nil, 0, drwa.ErrFinalityImport
		}
		return e.finishSelectedMetaReplay(cursor)
	}
	if remaining <= 2*e.hasher.Size() {
		return nil, 0, drwa.ErrFinalityImport
	}
	// The nonce index is the current selected-chain membership check. Each
	// exact header is independently hash-checked by the native reader.
	current, err := e.storage.Get(dataRetriever.GetHdrNonceHashDataUnit(h.shard), h.nonce.ToByteSlice(cursor.ShardNonce))
	if err != nil || !bytes.Equal(current, cursor.ShardHash) {
		return nil, 0, drwa.ErrFinalityImport
	}
	remaining -= len(current)
	nextHash, err := e.storage.Get(dataRetriever.GetHdrNonceHashDataUnit(h.shard), h.nonce.ToByteSlice(cursor.ShardNonce+1))
	if err != nil || len(nextHash) != e.hasher.Size() || remaining <= len(nextHash) {
		return nil, 0, drwa.ErrFinalityImport
	}
	remaining -= len(nextHash)
	next, err := e.readCanonicalStoredHeader(h, nextHash, &remaining, selectedHistoryRefusal)
	if err != nil || next.GetNonce() != cursor.ShardNonce+1 || !bytes.Equal(next.GetPrevHash(), cursor.ShardHash) ||
		(cursor.ShardNonce == h.genesisNonce && h.validator.IsHeaderConstructionValid(next, h.chain.GetGenesisHeader()) != nil) {
		return nil, 0, drwa.ErrFinalityImport
	}
	if cursor.ShardNonce != h.genesisNonce {
		prior, priorErr := e.readCanonicalStoredHeader(h, cursor.ShardHash, &remaining, selectedHistoryRefusal)
		if priorErr != nil || h.validator.IsHeaderConstructionValid(next, prior) != nil {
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
			return nil, 0, drwa.ErrFinalityImport
		}
		cursor.saved = nil
	}
	_, selected, root := h.chain.GetLastExecutedBlockHeaderAndInfo()
	if !bytes.Equal(selected, binding.Predecessor) || !bytes.Equal(root, binding.Root) ||
		e.acceptedNativeGenesis(h, binding) != nil {
		return nil, 0, drwa.ErrFinalityImport
	}
	if cursor.saved == nil {
		e.selectedMeta.retention.mut.Lock()
		err = e.saveReplayCursor(cursor)
		e.selectedMeta.retention.mut.Unlock()
		if err != nil {
			e.selectedMetaReplay = nil
			return nil, 0, errors.Join(drwa.ErrFinalityImport, err)
		}
	}
	if bytes.Equal(cursor.ShardHash, binding.Predecessor) && cursor.saved == nil {
		return e.finishSelectedMetaReplay(cursor)
	}
	return nil, 0, drwa.ErrFinalityImport
}

func (e *drwaFinalityEvidence) finishSelectedMetaReplay(cursor *selectedMetaReplayCursor) ([]byte, uint64, error) {
	// A completed non-authoritative cursor must not outlive its source reads:
	// the next operation reauthenticates the selected history and will refuse
	// if required retained inputs were subsequently pruned.
	e.selectedMeta.retention.mut.Lock()
	err := e.selectedMeta.retention.store.Remove([]byte(selectedMetaReplayKey))
	e.selectedMeta.retention.mut.Unlock()
	if err != nil && !errors.Is(err, storage.ErrKeyNotFound) {
		return nil, 0, drwa.ErrFinalityImport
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
		if len(ref) != e.hasher.Size() || *remaining <= len(ref) {
			return drwa.ErrFinalityImport
		}
		raw, err := e.RetainedMetaHeader(ref)
		if err != nil || len(raw) == 0 || len(raw) > *remaining-len(ref) ||
			!bytes.Equal(e.hasher.Compute(string(raw)), ref) {
			return drwa.ErrFinalityImport
		}
		*remaining -= len(ref) + len(raw)
		meta, err := process.UnmarshalMetaHeader(e.marshaller, raw)
		if err != nil || check.IfNil(meta) || meta.GetShardID() != core.MetachainShardId ||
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
			return drwa.ErrFinalityImport
		}
		if active {
			record, found := records[string(blockHash)]
			if found && (!record.Complete || !bytes.Equal(record.Parent, shard.GetPrevHash()) ||
				record.Shard != shard.GetShardID() || !bytes.Equal(record.Pre, pre) || record.PreNonce != preNonce ||
				!bytes.Equal(record.Post, cursor.MetaHash) || record.PostNonce != cursor.MetaNonce ||
				!bytes.Equal(record.Genesis, cursor.Genesis) || !bytes.Equal(record.Domain, cursor.Domain)) {
				return drwa.ErrFinalityImport
			}
		}
	}
	return nil
}
