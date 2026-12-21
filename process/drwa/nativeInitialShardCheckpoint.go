package drwa

import (
	"bytes"
	"encoding/json"
	"errors"

	"github.com/multiversx/mx-chain-core-go/data"
	"github.com/multiversx/mx-chain-go/storage"
	"github.com/multiversx/mx-chain-go/vm"
)

// InitialShardHistoryCheckpointStore is supplied by the installed native
// retention owner. It keeps this node's own extending checkpoint of the shard
// INITIAL metachain-header walk (R-2, option (a)): written only after a
// completed walk, trusted after a restart like this node's block store.
type InitialShardHistoryCheckpointStore interface {
	ReadInitialShardHistoryCheckpoint(identity []byte) ([]byte, error)
	WriteInitialShardHistoryCheckpoint(identity, raw []byte) error
}

const initialShardCheckpointVersion = 1

// initialShardCheckpointSemantics names what the walk verifies under R-8 M1:
// the hash-linked retained metachain header chain to the deployment genesis,
// the carried results of every header at or below the anchor's executed
// nonce and the anchor itself, with no post-genesis metachain state read.
var initialShardCheckpointSemantics = []byte("DRWA/INITIAL/shard-meta-headers/M1-no-meta-state/1")

type initialShardCheckpoint struct {
	Version       uint32
	Identity      []byte
	XHash         []byte
	XNonce        uint64
	Next          []byte
	CarriedDigest []byte
	PendingCount  uint64
	FoundAnchor   bool
	Digest        []byte
}

// shardCheckpointIdentity is the checkpoint identity without the executing
// block, its predecessor or the metachain anchor: those are the target of
// one extension. It binds the shard, the deployment identity, the
// verification semantics and the format version.
func (r *nativeInitialShardMetaReader) shardCheckpointIdentity(history nativeInitialShardHistoryData) ([]byte, error) {
	f, b := r.owner, history.binding
	if f.args.MetaControlInitial == nil {
		return nil, ErrFinalityImport
	}
	raw, err := json.Marshal(struct {
		Kind                                  string
		Version                               uint32
		Shard                                 uint32
		ChainID                               []byte
		Genesis, Domain, GenesisRoot, Initial []byte
		Semantics                             []byte
	}{"DRWA/INITIAL-SHARD-CHECKPOINT", initialShardCheckpointVersion, b.Shard, f.args.MetaControlInitial.ChainID,
		b.GenesisHash, b.Domain, b.GenesisRoot, b.InitialCommitment, initialShardCheckpointSemantics})
	if err != nil {
		return nil, ErrFinalityImport
	}
	return f.args.Hasher.Compute(string(raw)), nil
}

func (f *FinalityImport) shardCheckpointDigest(c *initialShardCheckpoint) ([]byte, error) {
	copy := *c
	copy.Digest = nil
	raw, err := json.Marshal(&copy)
	if err != nil || len(raw) > f.shardCursorMaxBytes() {
		return nil, ErrFinalityImport
	}
	return f.args.Hasher.Compute(string(raw)), nil
}

func (f *FinalityImport) loadShardCheckpoint(identity []byte) (*initialShardCheckpoint, error) {
	store, ok := f.args.Source.(InitialShardHistoryCheckpointStore)
	if !ok {
		return nil, nil
	}
	raw, err := store.ReadInitialShardHistoryCheckpoint(identity)
	if errors.Is(err, storage.ErrKeyNotFound) {
		return nil, nil
	}
	if err != nil {
		return nil, vm.DRWAStoreFault(errors.Join(vm.DRWALocalRecordFault("INITIAL shard checkpoint read"), err))
	}
	size := f.args.Hasher.Size()
	var c initialShardCheckpoint
	if len(raw) == 0 || len(raw) > f.shardCursorMaxBytes() || json.Unmarshal(raw, &c) != nil ||
		c.Version != initialShardCheckpointVersion || !bytes.Equal(c.Identity, identity) || len(c.XHash) != size ||
		len(c.Next) != size || len(c.CarriedDigest) != size || len(c.Digest) != size {
		return nil, errors.Join(vm.DRWALocalRecordFault("INITIAL shard checkpoint record"), ErrInitialCheckpointCorrupt)
	}
	digest, err := f.shardCheckpointDigest(&c)
	if err != nil || !bytes.Equal(digest, c.Digest) {
		return nil, errors.Join(vm.DRWALocalRecordFault("INITIAL shard checkpoint digest"), ErrInitialCheckpointCorrupt)
	}
	return &c, nil
}

func (f *FinalityImport) saveShardCheckpoint(c *initialShardCheckpoint) error {
	store, ok := f.args.Source.(InitialShardHistoryCheckpointStore)
	if !ok || c == nil {
		return nil
	}
	digest, err := f.shardCheckpointDigest(c)
	if err != nil {
		return err
	}
	c.Digest = digest
	raw, err := json.Marshal(c)
	if err != nil || len(raw) > f.shardCursorMaxBytes() {
		return ErrFinalityImport
	}
	if err = store.WriteInitialShardHistoryCheckpoint(c.Identity, raw); err != nil {
		return vm.DRWAStoreFault(errors.Join(vm.DRWALocalRecordFault("INITIAL shard checkpoint write"), err))
	}
	return nil
}

func (c *initialShardHistoryCursor) shardCheckpointState(nonce uint64) *initialShardCheckpoint {
	return &initialShardCheckpoint{Version: initialShardCheckpointVersion, Identity: bytes.Clone(c.checkpointIdentity),
		XHash: bytes.Clone(c.ChildHash), XNonce: nonce, Next: bytes.Clone(c.Next),
		CarriedDigest: bytes.Clone(c.CarriedDigest), PendingCount: c.PendingCount, FoundAnchor: c.FoundAnchor}
}

func sameShardCheckpointState(a, b *initialShardCheckpoint) bool {
	return a != nil && b != nil && a.XNonce == b.XNonce && bytes.Equal(a.XHash, b.XHash) &&
		bytes.Equal(a.Next, b.Next) && bytes.Equal(a.CarriedDigest, b.CarriedDigest) &&
		a.PendingCount == b.PendingCount && a.FoundAnchor == b.FoundAnchor
}

// trackShardCheckpointAnchor anchors X (D-4) with F = the anchor's executed
// metachain nonce: below it every checked result and root is independent of
// the anchor, and X is the highest header such that the result of every
// header at or below X is carried by a header at or below F. Every result is
// carried exactly once in a V3 chain, so a later anchor reaches X with the
// same state unless the anchor regressed or the chain differs, in which case
// the equality fails and the walk continues (fallback).
func (c *initialShardHistoryCursor) trackShardCheckpointAnchor(current data.HeaderHandler, anchorNonce uint64) {
	if c.checkpointIdentity == nil {
		return
	}
	if !c.anchorStarted {
		c.anchorStarted = true
		c.final = anchorNonce
		c.minOpen = anchorNonce + 1
	}
	if !c.anchorFixed && current.GetNonce() <= c.final {
		c.anchorFixed = true
		c.anchorNonce = min(c.final, c.minOpen-1)
	}
}

func (c *initialShardHistoryCursor) trackShardCarriedAbove(current data.HeaderHandler) {
	if c.checkpointIdentity == nil || c.anchorFixed || current.GetNonce() <= c.final {
		return
	}
	for _, result := range current.GetExecutionResultsHandlers() {
		if result != nil && result.GetHeaderNonce() < c.minOpen {
			c.minOpen = result.GetHeaderNonce()
		}
	}
}

// afterShardCheckpointStep snapshots S_X at the anchor and splices onto this
// node's checkpoint when the walk reaches its header with the same state.
func (f *FinalityImport) afterShardCheckpointStep(cursor *initialShardHistoryCursor, current data.HeaderHandler, genesisNonce uint64) (bool, error) {
	if cursor.checkpointIdentity == nil {
		return false, nil
	}
	nonce := current.GetNonce()
	if cursor.anchorFixed && cursor.anchor == nil && nonce == cursor.anchorNonce && nonce > genesisNonce {
		cursor.anchor = cursor.shardCheckpointState(nonce)
	}
	c := cursor.checkpoint
	if c == nil || nonce != c.XNonce {
		return false, nil
	}
	cursor.checkpoint = nil
	// A saved progress record of this walk is still being replayed and
	// compared: the walk does not splice before it is confirmed.
	if cursor.saved != nil || !sameShardCheckpointState(cursor.shardCheckpointState(nonce), c) {
		return false, nil
	}
	if store, ok := f.args.Source.(InitialShardPendingCarrierStore); ok {
		for target := range cursor.spilled {
			if err := store.RemoveInitialShardPendingCarrier(cursor.Identity, []byte(target)); err != nil {
				return false, errors.Join(vm.DRWALocalRecordFault("INITIAL shard pending locator removal"), err)
			}
		}
	}
	cursor.spilled = nil
	if cursor.anchor == nil {
		cursor.anchor = c
	}
	return true, nil
}

func (f *FinalityImport) completeShardCheckpoint(cursor *initialShardHistoryCursor) error {
	if cursor.checkpointIdentity == nil || cursor.anchor == nil {
		return nil
	}
	anchor := cursor.anchor
	cursor.anchor = nil
	if cursor.loaded != nil && sameShardCheckpointState(anchor, cursor.loaded) {
		return nil
	}
	return f.saveShardCheckpoint(anchor)
}
