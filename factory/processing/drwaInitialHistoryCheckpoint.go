package processing

import (
	"bytes"
	"encoding/hex"
	"encoding/json"
	"errors"

	"github.com/multiversx/mx-chain-core-go/data"
	"github.com/multiversx/mx-chain-go/process/drwa"
	"github.com/multiversx/mx-chain-go/storage"
	"github.com/multiversx/mx-chain-go/vm"
)

// The extending INITIAL checkpoint (ERROR_CLASS_RULES r1 §2.2, r2 §3.2
// option (a), R-2). A completed full-depth walk from a target P leaves this
// node's own trusted record C = (X, S_X): the hash and nonce of one walked
// header X and the walk's obligation state after processing X. The
// verification of everything below X is a deterministic function of the
// committed chain below X and S_X (the splice lemma), so a later walk from a
// descendant target that reaches X with the same state completes there.
// C is progress this node verified itself, never authority from elsewhere: it
// is written only after a completed walk and is trusted after a restart like
// this node's trie and block store. A record failing its own digest is a
// local record fault (the node stops and is resynced).
const initialNativeCheckpointPrefix = "DRWA/initial-native-checkpoint/1/"

const initialNativeCheckpointVersion = 1

// The verification-semantics labels of the checkpointed walks. A walk whose
// root or visit callback is not exactly the INITIAL plane's own check (for
// example the scoped re-admission walk, which must see every root) passes no
// label and is never checkpointed. Changing what a callback verifies
// requires a new label, which selects a different checkpoint.
var (
	initialCheckpointCanonicalSemantics = []byte("DRWA/INITIAL/canonical-links/1")
	initialCheckpointStateSemantics     = []byte("DRWA/INITIAL/plane-head-nonmembership/strict-predecessor/1")
	initialCheckpointOwnShardSemantics  = []byte("DRWA/INITIAL/own-shard-enabled-suffix-dormant-prefix/1")
)

type initialNativeCheckpoint struct {
	Version       uint32
	Identity      []byte
	XHash         []byte
	XNonce        uint64
	Next          []byte
	CarriedDigest []byte
	PendingCount  uint64
	First         bool
	Dormant       bool
	Digest        []byte
}

func initialNativeCheckpointKey(identity []byte) []byte {
	return []byte(initialNativeCheckpointPrefix + hex.EncodeToString(identity))
}

// initialNativeCheckpointIdentity is the checkpoint identity without the
// executing block, its predecessor or root: those are the target of one
// extension. It binds the mode, the shard, the deployment identity (chain,
// own-shard genesis, metachain genesis hash and root, network domain, INITIAL
// commitment), the verification-semantics digest and the format version.
func (e *drwaFinalityEvidence) initialNativeCheckpointIdentity(binding drwa.NativeInitialPlaneBinding,
	mode uint8, semantics []byte) ([]byte, error) {
	h := e.history
	if h == nil || len(semantics) == 0 {
		return nil, drwa.ErrFinalityImport
	}
	if mode == initialNativeOwnShard {
		semantics = append(bytes.Clone(semantics), h.localActivationDigest...)
	}
	raw, err := json.Marshal(struct {
		Kind                                  string
		Version                               uint32
		Mode                                  uint8
		Shard                                 uint32
		ChainID, ShardGenesis                 []byte
		Genesis, Domain, GenesisRoot, Initial []byte
		Semantics                             []byte
	}{"DRWA/INITIAL-CHECKPOINT", initialNativeCheckpointVersion, mode, h.shard, h.chainID, h.genesisHash,
		binding.GenesisHash, binding.Domain, binding.GenesisRoot, binding.InitialCommitment, semantics})
	if err != nil {
		return nil, drwa.ErrFinalityImport
	}
	return e.hasher.Compute(string(raw)), nil
}

func (e *drwaFinalityEvidence) initialNativeCheckpointDigest(c *initialNativeCheckpoint) ([]byte, error) {
	copy := *c
	copy.Digest = nil
	raw, err := json.Marshal(&copy)
	if err != nil || len(raw) > e.initialNativeCursorMaxBytes() {
		return nil, drwa.ErrFinalityImport
	}
	return e.hasher.Compute(string(raw)), nil
}

// loadInitialNativeCheckpoint returns nil when this node has no checkpoint
// for the identity. Present bytes that are not this node's own valid record
// are a local record fault (S2): never a public outcome.
func (e *drwaFinalityEvidence) loadInitialNativeCheckpoint(identity []byte) (*initialNativeCheckpoint, error) {
	if e.retention == nil || e.retention.store == nil || len(identity) != e.hasher.Size() {
		return nil, nil
	}
	e.retention.mut.Lock()
	raw, err := e.retention.store.Get(initialNativeCheckpointKey(identity))
	e.retention.mut.Unlock()
	if errors.Is(err, storage.ErrKeyNotFound) {
		return nil, nil
	}
	if err != nil {
		return nil, vm.DRWAStoreFault(errors.Join(vm.DRWALocalRecordFault("INITIAL checkpoint read"), err))
	}
	if len(raw) == 0 || len(raw) > e.initialNativeCursorMaxBytes() {
		return nil, errors.Join(vm.DRWALocalRecordFault("INITIAL checkpoint bytes"), drwa.ErrInitialCheckpointCorrupt)
	}
	var c initialNativeCheckpoint
	size := e.hasher.Size()
	if err := json.Unmarshal(raw, &c); err != nil {
		return nil, vm.DRWALocalRecordFault("INITIAL checkpoint record", drwa.ErrInitialCheckpointCorrupt, err)
	}
	if c.Version != initialNativeCheckpointVersion ||
		!bytes.Equal(c.Identity, identity) || len(c.XHash) != size || len(c.Next) != size ||
		len(c.CarriedDigest) != size || len(c.Digest) != size {
		return nil, errors.Join(vm.DRWALocalRecordFault("INITIAL checkpoint record"), drwa.ErrInitialCheckpointCorrupt)
	}
	digest, err := e.initialNativeCheckpointDigest(&c)
	if err != nil || !bytes.Equal(digest, c.Digest) {
		return nil, errors.Join(vm.DRWALocalRecordFault("INITIAL checkpoint digest"), drwa.ErrInitialCheckpointCorrupt)
	}
	return &c, nil
}

func (e *drwaFinalityEvidence) saveInitialNativeCheckpoint(c *initialNativeCheckpoint) error {
	if e.retention == nil || e.retention.store == nil || c == nil {
		return nil // detached fixtures: no persisted checkpoint
	}
	digest, err := e.initialNativeCheckpointDigest(c)
	if err != nil {
		return err
	}
	c.Digest = digest
	raw, err := json.Marshal(c)
	if err != nil || len(raw) > e.initialNativeCursorMaxBytes() || len(raw) > e.retention.maxBytes {
		return drwa.ErrFinalityImport
	}
	e.retention.mut.Lock()
	err = e.retention.store.Put(initialNativeCheckpointKey(c.Identity), raw)
	e.retention.mut.Unlock()
	if err != nil {
		return vm.DRWAStoreFault(errors.Join(vm.DRWALocalRecordFault("INITIAL checkpoint write"), err))
	}
	return nil
}

// initialCheckpointState is the obligation state S of a walk after it
// processed the header it last read (cursor.ChildHash).
func (c *initialNativeHistoryCursor) checkpointState(identity []byte, nonce uint64) *initialNativeCheckpoint {
	return &initialNativeCheckpoint{Version: initialNativeCheckpointVersion, Identity: bytes.Clone(identity),
		XHash: bytes.Clone(c.ChildHash), XNonce: nonce, Next: bytes.Clone(c.Next),
		CarriedDigest: bytes.Clone(c.CarriedDigest), PendingCount: c.PendingCount, First: c.First, Dormant: c.Dormant}
}

// sameInitialCheckpointState is the splice equality S'_X = S_X: the same
// header X, the same open-obligation multiset by digest and count, and the
// same flags.
func sameInitialCheckpointState(a, b *initialNativeCheckpoint) bool {
	return a != nil && b != nil && a.XNonce == b.XNonce && bytes.Equal(a.XHash, b.XHash) &&
		bytes.Equal(a.Next, b.Next) && bytes.Equal(a.CarriedDigest, b.CarriedDigest) &&
		a.PendingCount == b.PendingCount && a.First == b.First && a.Dormant == b.Dormant
}

// initialCheckpointAnchor tracks the walk's carry map to anchor X (D-4):
// F = min(final nonce, P), and X is the highest header such that the
// execution result of every header at or below X is carried by a header at
// or below F. A V3 chain carries every result exactly once
// (process/block/executionResultsVerifier.go:77-82,163-178), and every header
// at or below F is final, so no later header carries a result for a block at
// or below X: a steady extension then reaches X with S'_X = S_X. Finality only
// picks X; correctness rests on the equality check alone.
func (c *initialNativeHistoryCursor) trackCheckpointAnchor(parent data.HeaderHandler, predecessor bool, final uint64) {
	if c == nil || c.checkpointIdentity == nil {
		return
	}
	nonce := parent.GetNonce()
	if predecessor && !c.anchorStarted {
		c.anchorStarted = true
		c.final = min(final, nonce)
		c.minOpen = nonce // P's own result is not carried by any walked header
	}
	if !c.anchorStarted || c.anchorFixed {
		return
	}
	if nonce <= c.final {
		c.anchorFixed = true
		if c.minOpen > 0 {
			c.anchorNonce = min(c.final, c.minOpen-1)
		}
	}
}

func (c *initialNativeHistoryCursor) trackCarriedAbove(parent data.HeaderHandler) {
	if c == nil || c.checkpointIdentity == nil || !c.anchorStarted || c.anchorFixed || parent.GetNonce() <= c.final {
		return
	}
	for _, result := range parent.GetExecutionResultsHandlers() {
		if result != nil && result.GetHeaderNonce() < c.minOpen {
			c.minOpen = result.GetHeaderNonce()
		}
	}
}

// afterCheckpointStep runs after a non-genesis header was fully processed. It
// snapshots S_X at the anchor and splices onto this node's checkpoint C when
// the walk reaches C's header with the same state. A walk that reaches C's
// nonce with another hash or state falls back to the full walk (C unused).
func (e *drwaFinalityEvidence) afterCheckpointStep(cursor *initialNativeHistoryCursor, parent data.HeaderHandler, genesisNonce uint64) (bool, error) {
	if cursor.checkpointIdentity == nil {
		return false, nil
	}
	nonce := parent.GetNonce()
	if cursor.anchorFixed && cursor.anchor == nil && nonce == cursor.anchorNonce && nonce > genesisNonce {
		cursor.anchor = cursor.checkpointState(cursor.checkpointIdentity, nonce)
	}
	c := cursor.checkpoint
	if c == nil || nonce != c.XNonce {
		return false, nil
	}
	cursor.checkpoint = nil
	// A saved progress record of this same walk is still being replayed and
	// compared (progress, not authority): the walk may not complete before
	// it is confirmed, so it does not splice.
	if cursor.saved != nil || !sameInitialCheckpointState(cursor.checkpointState(cursor.checkpointIdentity, nonce), c) {
		return false, nil
	}
	// S'_X = S_X: the verification below X is the one C already established.
	for target := range cursor.spilled {
		if err := e.removeInitialNativePending(cursor, []byte(target)); err != nil {
			return false, err
		}
	}
	cursor.spilled = nil
	if cursor.anchor == nil {
		cursor.anchor = c
	}
	return true, nil
}

// completeInitialCheckpoint keeps the new anchor as this node's checkpoint
// after a completed walk (C is written only then, and only at X).
func (e *drwaFinalityEvidence) completeInitialCheckpoint(cursor *initialNativeHistoryCursor) error {
	if cursor.checkpointIdentity == nil || cursor.anchor == nil {
		return nil
	}
	anchor := cursor.anchor
	cursor.anchor = nil
	if cursor.loaded != nil && sameInitialCheckpointState(anchor, cursor.loaded) {
		return nil
	}
	return e.saveInitialNativeCheckpoint(anchor)
}
