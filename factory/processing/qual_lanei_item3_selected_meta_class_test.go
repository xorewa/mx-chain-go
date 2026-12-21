package processing

import (
	"bytes"
	"errors"
	"testing"

	"github.com/multiversx/mx-chain-core-go/data"
	"github.com/multiversx/mx-chain-core-go/data/block"
	"github.com/multiversx/mx-chain-go/dataRetriever"
	"github.com/multiversx/mx-chain-go/process/drwa"
	"github.com/multiversx/mx-chain-go/storage"
	"github.com/multiversx/mx-chain-go/vm"
	"github.com/stretchr/testify/require"
)

// Lane I item 3 (sub-lane A, error class rules r1 R-1 and rule W): every
// return of the selected-meta replay is classed at its source, because the
// shard INITIAL plane now propagates the class (process/drwa
// keepNodeLocalFault(selectedErr, ErrFinalityImport)) instead of wrapping
// the whole replay as node-local. The plane side is
// process/drwa TestQualClaudeN2SelectedHistoryFailureIsNodeLocalOnThePlane.

type laneIReplayGetFailure struct {
	storage.Storer
	key     string
	failure error
}

func (s *laneIReplayGetFailure) Get(key []byte) ([]byte, error) {
	target := s.key
	if target == "" {
		target = selectedMetaReplayKey
	}
	if bytes.Equal(key, []byte(target)) && s.failure != nil {
		return nil, s.failure
	}
	return s.Storer.Get(key)
}

// laneIMovingChain reports another selected root from its n-th observation
// on: this node's live chain moved under the replay's detached read.
type laneIMovingChain struct {
	nativeAcceptedHistoryChain
	calls, from int
}

func (c *laneIMovingChain) GetLastExecutedBlockHeaderAndInfo() (data.HeaderHandler, []byte, []byte) {
	header, hash, root := c.nativeAcceptedHistoryChain.GetLastExecutedBlockHeaderAndInfo()
	c.calls++
	if c.calls >= c.from {
		root = append(bytes.Clone(root[:len(root)-1]), root[len(root)-1]^1)
	}
	return header, hash, root
}

func requireLaneINodeLocal(t *testing.T, err error, causes ...error) {
	t.Helper()
	require.Equal(t, vm.DRWANodeLocal, vm.ClassOfDRWAError(err), "%v", err)
	require.ErrorIs(t, err, vm.ErrDRWAExecution, "the block fails and the node stops")
	require.ErrorIs(t, err, drwa.ErrFinalityImport, "the refusal sentinel is kept for errors.Is")
	require.NotErrorIs(t, err, vm.ErrDRWANativeWorkPending)
	for _, cause := range causes {
		require.ErrorIs(t, err, cause, "the cause is kept")
	}
}

func requireLaneIDeterministic(t *testing.T, err error) {
	t.Helper()
	require.Equal(t, drwa.ErrFinalityImport, err, "the public refusal")
	require.NotErrorIs(t, err, vm.ErrDRWAExecution)
	require.Equal(t, vm.DRWADeterministic, vm.ClassOfDRWAError(err))
}

// laneISelectedMetaReplayClasses runs inside the selected replay fixture
// (c2jCanonicalInitialPredecessorFixture), on its authenticated chain.
func laneISelectedMetaReplayClasses(t *testing.T, source *drwaFinalityEvidence, binding drwa.NativeInitialPlaneBinding,
	store dataRetriever.StorageService, parent data.HeaderHandler, shard uint32,
	meta1 *block.MetaBlock, meta1Hash []byte, meta2 *block.MetaBlock, meta2Hash []byte) {
	reset := func() {
		source.selectedMetaReplay, source.selectedMetaNeedsResume = nil, false
		jDropSelectedMetaCheckpoints(source)
		_ = source.retention.store.Remove([]byte(selectedMetaReplayKey))
	}
	reset()
	defer reset()
	require.Greater(t, parent.GetNonce(), uint64(1), "the replay needs more than one step")

	t.Run("store fault: this node's nonce index read is node-local", func(t *testing.T) {
		defer reset()
		failure := errors.New("SYNTHETIC: this node's nonce index is unavailable")
		oldStorage := source.storage
		defer func() { source.storage = oldStorage }()
		source.storage = &qualDurableReplayStorage{StorageService: store,
			get: func(unit dataRetriever.UnitType, key []byte) ([]byte, error) {
				if unit == dataRetriever.GetHdrNonceHashDataUnit(shard) {
					return nil, failure
				}
				return store.Get(unit, key)
			}}
		_, _, err := source.resumeSelectedMetaPredecessor(binding)
		requireLaneINodeLocal(t, err, failure)
		// The plane entry: the one-read attempt is retried as pending, the
		// resumable replay then reports this node's store fault.
		reset()
		_, err = source.NativeSelectedMetaPredecessor(binding)
		require.Equal(t, vm.DRWAPending, vm.ClassOfDRWAError(err))
		reset()
		source.selectedMetaNeedsResume = true
		_, err = source.NativeSelectedMetaPredecessor(binding)
		requireLaneINodeLocal(t, err, failure)
	})
	t.Run("store fault: this node's header store read is node-local", func(t *testing.T) {
		defer reset()
		failure := errors.New("SYNTHETIC: this node's header store is unavailable")
		oldStorage := source.storage
		defer func() { source.storage = oldStorage }()
		source.storage = &qualDurableReplayStorage{StorageService: store,
			get: func(unit dataRetriever.UnitType, key []byte) ([]byte, error) {
				if unit == dataRetriever.GetHeadersDataUnit(shard) {
					return nil, failure
				}
				return store.Get(unit, key)
			}}
		_, _, err := source.resumeSelectedMetaPredecessor(binding)
		requireLaneINodeLocal(t, err, failure)
	})
	t.Run("store fault: this node's context and auxiliary records are node-local", func(t *testing.T) {
		defer reset()
		oldStore := source.selectedMeta.retention.store
		defer func() { source.selectedMeta.retention.store = oldStore }()
		failure := errors.New("SYNTHETIC: context read unavailable")
		source.selectedMeta.retention.store = &laneIReplayGetFailure{Storer: oldStore, key: selectedMetaContextKey, failure: failure}
		_, _, err := source.resumeSelectedMetaPredecessor(binding)
		requireLaneINodeLocal(t, err, failure)
		source.selectedMeta.retention.store = oldStore
		require.NoError(t, oldStore.Put([]byte(selectedMetaContextKey), []byte("not a context record")))
		_, _, err = source.resumeSelectedMetaPredecessor(binding)
		requireLaneINodeLocal(t, err)
		require.NoError(t, source.selectedMeta.save([]selectedMetaContextRecord{}))
		// The context load measures the cursor record (auxiliaryBytes).
		source.selectedMeta.retention.store = &laneIReplayGetFailure{Storer: oldStore, failure: failure}
		_, _, err = source.resumeSelectedMetaPredecessor(binding)
		requireLaneINodeLocal(t, err, failure)
		source.selectedMeta.retention.store = oldStore
		require.NoError(t, oldStore.Remove([]byte(selectedMetaContextKey)))
	})
	t.Run("store fault: the one-read meta header miss is node-local", func(t *testing.T) {
		oldEntries := source.retention.entries
		defer func() { source.retention.entries = oldEntries }()
		filtered := make([]finalityEvidencePin, 0, len(oldEntries))
		for _, pin := range oldEntries {
			if !bytes.Equal(pin.Hash, meta2Hash) && !bytes.Equal(pin.Hash, meta1Hash) {
				filtered = append(filtered, pin)
			}
		}
		source.retention.entries = filtered
		_, _, err := source.selectedMetaPredecessorOneRead(binding)
		requireLaneINodeLocal(t, err, storage.ErrKeyNotFound)
	})
	t.Run("local record: this node's live parent no longer matches the binding", func(t *testing.T) {
		defer reset()
		stale := binding
		stale.Root = source.hasher.Compute("SYNTHETIC: another selected root")
		_, _, err := source.resumeSelectedMetaPredecessor(stale)
		requireLaneINodeLocal(t, err)
		// The binding is this node's own accepted-genesis observation.
		foreign := binding
		foreign.Domain = source.hasher.Compute("SYNTHETIC: another domain")
		_, _, err = source.resumeSelectedMetaPredecessor(foreign)
		requireLaneINodeLocal(t, err)
		require.ErrorContains(t, err, "DRWA node configuration")
	})
	t.Run("context changed: the live chain moved under the detached read", func(t *testing.T) {
		defer reset()
		oldChain := source.history.chain
		defer func() { source.history.chain = oldChain }()
		moving := &laneIMovingChain{nativeAcceptedHistoryChain: oldChain, from: 2}
		source.history.chain = moving
		_, _, err := source.resumeSelectedMetaPredecessor(binding)
		requireLaneINodeLocal(t, err)
		require.ErrorContains(t, err, "context changed")
		require.Equal(t, 2, moving.calls)
	})
	t.Run("store fault: a retained meta header miss is node-local", func(t *testing.T) {
		cursor := &selectedMetaReplayCursor{Version: 1, MetaHash: bytes.Clone(meta1Hash), MetaNonce: meta1.Nonce,
			metaHeader: meta1, Completed: make(map[string]map[string]bool)}
		absent := source.hasher.Compute("SYNTHETIC: meta header this node does not retain")
		step := &block.HeaderV3{ShardID: shard, MetaBlockHashes: [][]byte{absent}}
		remaining := qualEvidenceLimits().AggregateBytes
		err := source.advanceReplayBlock(cursor, step, source.hasher.Compute("block"), nil, &remaining)
		requireLaneINodeLocal(t, err, storage.ErrKeyNotFound)
		require.Equal(t, qualEvidenceLimits().AggregateBytes, remaining)
	})
	t.Run("restart: this node's cursor record is node-local", func(t *testing.T) {
		defer reset()
		oldStore := source.selectedMeta.retention.store
		defer func() { source.selectedMeta.retention.store = oldStore }()
		failure := errors.New("SYNTHETIC: cursor read unavailable")
		source.selectedMeta.retention.store = &laneIReplayGetFailure{Storer: oldStore, failure: failure}
		_, err := source.loadReplayCursor()
		requireLaneINodeLocal(t, err, failure)
		_, _, err = source.resumeSelectedMetaPredecessor(binding)
		requireLaneINodeLocal(t, err, failure)
		source.selectedMeta.retention.store = oldStore
		require.NoError(t, oldStore.Put([]byte(selectedMetaReplayKey), []byte("{")))
		_, err = source.loadReplayCursor()
		requireLaneINodeLocal(t, err)
		require.NoError(t, oldStore.Put([]byte(selectedMetaReplayKey), []byte(`{"Version":1,"Digest":"`+
			"AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA="+`"}`)))
		_, err = source.loadReplayCursor()
		requireLaneINodeLocal(t, err)
	})
	t.Run("deterministic: hash-authenticated committed content", func(t *testing.T) {
		cursor := &selectedMetaReplayCursor{Version: 1, MetaHash: bytes.Clone(meta1Hash), MetaNonce: meta1.Nonce,
			metaHeader: meta1, Completed: make(map[string]map[string]bool)}
		bad := &block.HeaderV3{ShardID: shard, MiniBlockHeaders: []block.MiniBlockHeader{{Hash: []byte("short")}}}
		remaining := qualEvidenceLimits().AggregateBytes
		requireLaneIDeterministic(t, source.advanceReplayBlock(cursor, bad, source.hasher.Compute("block"), nil, &remaining))
		// A retained, hash-authenticated meta header that does not extend the
		// replayed meta chain (link refusal).
		ahead := &selectedMetaReplayCursor{Version: 1, MetaHash: bytes.Clone(meta2Hash), MetaNonce: meta2.Nonce,
			metaHeader: meta2, Completed: make(map[string]map[string]bool)}
		back := &block.HeaderV3{ShardID: shard, MetaBlockHashes: [][]byte{bytes.Clone(meta1Hash)}}
		requireLaneIDeterministic(t, source.advanceReplayBlock(ahead, back, source.hasher.Compute("block"), nil, &remaining))
		bogus := &block.HeaderV3{ShardID: shard, MetaBlockHashes: [][]byte{[]byte("short meta reference")}}
		requireLaneIDeterministic(t, source.advanceReplayBlock(ahead, bogus, source.hasher.Compute("block"), nil, &remaining))
	})
	t.Run("per-node budget: nativeReadBytes is a configuration fault", func(t *testing.T) {
		defer reset()
		_, resultBytes, err := source.selectedNativeHistoryParent(source.history, binding)
		require.NoError(t, err)
		oldBudget := source.history.maxBytes
		defer func() { source.history.maxBytes = oldBudget }()
		source.history.maxBytes = resultBytes
		_, _, err = source.resumeSelectedMetaPredecessor(binding)
		requireLaneINodeLocal(t, err)
		require.ErrorContains(t, err, "DRWA node configuration")
		source.history.maxBytes = oldBudget
		// A header over the per-node remainder is the budget, not content;
		// the failed read consumes nothing.
		remaining := 2 * source.hasher.Size()
		_, err = source.readReplayStoredHeader(source.history, binding.Predecessor, &remaining)
		requireLaneINodeLocal(t, err)
		require.ErrorContains(t, err, "DRWA node configuration")
		require.Equal(t, 2*source.hasher.Size(), remaining)
		remaining = qualEvidenceLimits().AggregateBytes
		header, err := source.readReplayStoredHeader(source.history, binding.Predecessor, &remaining)
		require.NoError(t, err)
		require.Equal(t, parent.GetNonce(), header.GetNonce())
		require.Less(t, remaining, qualEvidenceLimits().AggregateBytes)
	})
	t.Run("local record: this node's context record disagrees with the replay", func(t *testing.T) {
		defer reset()
		defer func() { require.NoError(t, source.selectedMeta.save([]selectedMetaContextRecord{})) }()
		duplicate := selectedMetaContextRecord{Block: bytes.Clone(binding.Predecessor), Parent: parent.GetPrevHash(),
			Pre: bytes.Clone(meta1Hash), Post: bytes.Clone(meta1Hash), Genesis: bytes.Clone(binding.GenesisHash),
			Domain: bytes.Clone(binding.Domain), Shard: shard, PreNonce: 1, PostNonce: 1, Complete: true}
		require.NoError(t, source.selectedMeta.save([]selectedMetaContextRecord{duplicate, duplicate}))
		_, _, err := source.resumeSelectedMetaPredecessor(binding)
		requireLaneINodeLocal(t, err)
	})
	t.Run("local record: this node's commit observation disagrees at the replayed block", func(t *testing.T) {
		defer reset()
		defer func() { require.NoError(t, source.selectedMeta.save([]selectedMetaContextRecord{})) }()
		wrong := selectedMetaContextRecord{Block: bytes.Clone(binding.Predecessor), Parent: parent.GetPrevHash(),
			Pre: bytes.Clone(meta2Hash), Post: bytes.Clone(meta2Hash), Genesis: bytes.Clone(binding.GenesisHash),
			Domain: bytes.Clone(binding.Domain), Shard: shard, PreNonce: 2, PostNonce: 2, Complete: true}
		require.NoError(t, source.selectedMeta.save([]selectedMetaContextRecord{wrong}))
		var err error
		for attempt := 0; attempt < 4; attempt++ {
			_, _, err = source.resumeSelectedMetaPredecessor(binding)
			if vm.ClassOfDRWAError(err) != vm.DRWAPending {
				break
			}
		}
		requireLaneINodeLocal(t, err)
		require.ErrorContains(t, err, "context record disagrees with the replay")
	})
	t.Run("pending: the progress stop", func(t *testing.T) {
		defer reset()
		_, _, err := source.resumeSelectedMetaPredecessor(binding)
		require.Equal(t, vm.DRWAPending, vm.ClassOfDRWAError(err))
		require.ErrorIs(t, err, drwa.ErrInitialHistoryIncomplete)
		require.ErrorIs(t, err, drwa.ErrFinalityImport)
	})
	t.Run("local record: a target change without a checkpoint is node-local, not pending", func(t *testing.T) {
		defer reset()
		source.selectedMetaReplay = &selectedMetaReplayCursor{Target: source.hasher.Compute("other selected parent")}
		source.selectedMetaNeedsResume = true
		_, _, err := source.selectedMetaPredecessor(binding)
		requireLaneINodeLocal(t, err)
	})
}
