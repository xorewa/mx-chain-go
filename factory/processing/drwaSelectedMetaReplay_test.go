package processing

import (
	"bytes"
	"encoding/json"
	"errors"
	"path/filepath"
	"testing"

	"github.com/multiversx/mx-chain-core-go/data"
	"github.com/multiversx/mx-chain-core-go/data/block"
	converter "github.com/multiversx/mx-chain-core-go/data/typeConverters/uint64ByteSlice"
	"github.com/multiversx/mx-chain-core-go/hashing"
	"github.com/multiversx/mx-chain-core-go/marshal"
	"github.com/multiversx/mx-chain-go/dataRetriever"
	factoryMock "github.com/multiversx/mx-chain-go/factory/mock"
	"github.com/multiversx/mx-chain-go/process/drwa"
	"github.com/multiversx/mx-chain-go/storage"
	"github.com/multiversx/mx-chain-go/storage/database"
	"github.com/multiversx/mx-chain-go/storage/storageunit"
	"github.com/multiversx/mx-chain-go/vm"
	"github.com/stretchr/testify/require"
)

type c2jReplayRemoveFailure struct {
	storage.Storer
	failure error
}

func (s *c2jReplayRemoveFailure) Remove(key []byte) error {
	if bytes.Equal(key, []byte(selectedMetaReplayKey)) && s.failure != nil {
		return s.failure
	}
	return s.Storer.Remove(key)
}

type c2jReplayPutFailure struct {
	storage.Storer
	failure error
}

type y10CheckpointPutFailure struct {
	storage.Storer
	failure error
}

func (s *y10CheckpointPutFailure) Put(key, value []byte) error {
	if bytes.Equal(key, []byte(selectedMetaCheckpointLatestKey)) {
		return s.failure
	}
	return s.Storer.Put(key, value)
}

type y10SelectedContextReadFailure struct {
	storage.Storer
	failure error
}

type y10SelectedContextReadHook struct {
	storage.Storer
	before func()
}

func (s *y10SelectedContextReadHook) Get(key []byte) ([]byte, error) {
	if bytes.Equal(key, []byte(selectedMetaContextKey)) {
		s.before()
	}
	return s.Storer.Get(key)
}

func (s *y10SelectedContextReadFailure) Get(key []byte) ([]byte, error) {
	if bytes.Equal(key, []byte(selectedMetaContextKey)) {
		return nil, s.failure
	}
	return s.Storer.Get(key)
}

func (s *c2jReplayPutFailure) Put(key, value []byte) error {
	if bytes.Equal(key, []byte(selectedMetaReplayKey)) && s.failure != nil {
		return s.failure
	}
	return s.Storer.Put(key, value)
}

func c2jCanonicalInitialPredecessorFixture(t *testing.T, source *drwaFinalityEvidence,
	chain nativeAcceptedHistoryChain, store dataRetriever.StorageService,
	identity *drwa.DeploymentIdentity, genesisRoot []byte, metaGenesis, meta1 *block.MetaBlock,
	meta1Hash []byte, meta2 *block.MetaBlock, meta2Hash []byte,
	parent data.HeaderHandler, parentHash, parentRoot []byte, shard uint32,
	hash hashing.Hasher, mar marshal.Marshalizer) {
	t.Helper()
	retentionRoot := t.TempDir()
	fixture := t
	pins, err := openDRWAFinalityEvidenceRetention(store, retentionRoot, qualEvidenceDBConfig(),
		hash.Size(), qualEvidenceLimits(), true)
	require.NoError(t, err)
	source.retention = pins
	source.selectedMeta = &selectedMetaContextHistory{retention: pins, maxBytes: qualEvidenceLimits().AggregateBytes}
	source.history.localActivation = func(_ uint32, round uint64) (bool, error) { return round >= 2, nil }
	retain := func(meta *block.MetaBlock, digest []byte) {
		raw, marshalErr := mar.Marshal(meta)
		require.NoError(t, marshalErr)
		require.NoError(t, source.retention.retain(dataRetriever.MetaBlockUnit, 0, digest, raw, hash.Compute(string(digest))))
	}
	retain(meta1, meta1Hash)
	retain(meta2, meta2Hash)
	child := &block.HeaderV3{ShardID: shard, Nonce: parent.GetNonce() + 1, Round: parent.GetRound() + 1,
		Epoch: parent.GetEpoch(), PrevHash: parentHash, ChainID: metaGenesis.ChainID}
	childRaw, err := mar.Marshal(child)
	require.NoError(t, err)
	childHash := hash.Compute(string(childRaw))
	binding := drwa.NativeInitialPlaneBinding{Shard: shard, Executing: childHash,
		Predecessor: parentHash, Root: parentRoot, Domain: identity.Domain(),
		GenesisHash: identity.GenesisHash(), GenesisRoot: genesisRoot}
	t.Run("resume-requires-native-replay-owners", func(t *testing.T) {
		var absent *drwaFinalityEvidence
		partial, nonce, readErr := absent.resumeSelectedMetaPredecessor(binding)
		require.ErrorIs(t, readErr, drwa.ErrFinalityImport)
		require.Equal(t, vm.DRWANodeLocal, vm.ClassOfDRWAError(readErr))
		require.Nil(t, partial)
		require.Zero(t, nonce)
		partial, nonce, readErr = absent.selectedMetaPredecessorOneRead(binding)
		require.ErrorIs(t, readErr, drwa.ErrFinalityImport)
		require.Equal(t, vm.DRWANodeLocal, vm.ClassOfDRWAError(readErr))
		require.Nil(t, partial)
		require.Zero(t, nonce)
		old := source.selectedMeta
		source.selectedMeta = nil
		defer func() { source.selectedMeta = old }()
		partial, nonce, readErr = source.resumeSelectedMetaPredecessor(binding)
		require.ErrorIs(t, readErr, drwa.ErrFinalityImport)
		require.Equal(t, vm.DRWANodeLocal, vm.ClassOfDRWAError(readErr))
		require.Nil(t, partial)
		require.Zero(t, nonce)
		partial, nonce, readErr = source.selectedMetaPredecessorOneRead(binding)
		require.ErrorIs(t, readErr, drwa.ErrFinalityImport)
		require.Equal(t, vm.DRWANodeLocal, vm.ClassOfDRWAError(readErr))
		require.Nil(t, partial)
		require.Zero(t, nonce)
	})
	t.Run("resume-refuses-second-local-identity-read-failure", func(t *testing.T) {
		original := source.history.deployment
		defer func() { source.history.deployment = original }()
		reads := 0
		source.history.deployment = func() *drwa.DeploymentIdentity {
			reads++
			if reads == 2 {
				return nil
			}
			return identity
		}
		partial, nonce, readErr := source.resumeSelectedMetaPredecessor(binding)
		require.Equal(t, 2, reads, "accepted genesis succeeded; the second identity read failed")
		require.ErrorIs(t, readErr, drwa.ErrFinalityImport)
		require.Equal(t, vm.DRWANodeLocal, vm.ClassOfDRWAError(readErr))
		require.Contains(t, readErr.Error(), "deployment identity")
		require.Nil(t, partial, "a lost local identity cannot publish P")
		require.Zero(t, nonce)
	})
	t.Run("selected-owner-binding-refuses-unavailable-input", func(t *testing.T) {
		_, readErr := (*drwaFinalityEvidence)(nil).selectedMetaBinding(childHash)
		require.ErrorIs(t, readErr, drwa.ErrFinalityImport)
		_, readErr = source.selectedMetaBinding([]byte("short execution hash"))
		require.ErrorIs(t, readErr, drwa.ErrFinalityImport)
		old := source.history.deployment
		defer func() { source.history.deployment = old }()
		source.history.deployment = func() *drwa.DeploymentIdentity { return nil }
		_, readErr = source.selectedMetaBinding(childHash)
		require.ErrorIs(t, readErr, drwa.ErrFinalityImport)
		// Lane I item 3: this node's own identity unit (node-local).
		require.Equal(t, vm.DRWANodeLocal, vm.ClassOfDRWAError(readErr))
	})
	t.Run("selected-owner-binding-refuses-missing-local-execution", func(t *testing.T) {
		oldResult := chain.GetLastExecutionResult()
		incomplete := &block.ExecutionResult{BaseExecutionResult: &block.BaseExecutionResult{
			HeaderHash: parentHash, HeaderNonce: parent.GetNonce(), HeaderRound: parent.GetRound(),
			HeaderEpoch: parent.GetEpoch(), RootHash: []byte("short root")}}
		chain.SetLastExecutionInfo(parent, incomplete)
		defer chain.SetLastExecutionInfo(parent, oldResult)
		found, readErr := source.selectedMetaBinding(childHash)
		require.ErrorIs(t, readErr, drwa.ErrFinalityImport)
		require.Equal(t, vm.DRWADeterministic, vm.ClassOfDRWAError(readErr))
		require.Empty(t, found.Predecessor)
		require.Empty(t, found.Root)
	})

	t.Run("positive-selected-fully-processed-prefix", func(t *testing.T) {
		actual, nonce, readErr := source.selectedMetaPredecessor(binding)
		require.NoError(t, readErr)
		require.Equal(t, meta1Hash, actual, "the last listed partial reference is ahead of P")
		require.Equal(t, uint64(1), nonce)
		viaInterface, readErr := source.NativeSelectedMetaPredecessor(binding)
		require.NoError(t, readErr)
		require.Equal(t, actual, viaInterface)
		require.True(t, source.SelectedMetaContextActive(child))
		require.False(t, source.SelectedMetaContextActive(&block.HeaderV3{ShardID: shard + 1}))
	})
	t.Run("composite cached predecessor rechecks native owners", func(t *testing.T) {
		var absent *drwaFinalityEvidence
		missing, missingErr := absent.NativeSelectedMetaPredecessor(binding)
		require.ErrorIs(t, missingErr, drwa.ErrFinalityImport)
		require.Nil(t, missing)
		require.NoError(t, source.BeginNativeInitialComposite(binding))
		defer source.EndNativeInitialComposite(false)
		first, readErr := source.NativeSelectedMetaPredecessor(binding)
		require.NoError(t, readErr)
		require.Equal(t, meta1Hash, first)
		require.Equal(t, meta1Hash, source.initialCompositeMetaHash)
		cached, readErr := source.NativeSelectedMetaPredecessor(binding)
		require.NoError(t, readErr)
		require.Equal(t, first, cached)
		cached[0] ^= 1
		require.Equal(t, meta1Hash, source.initialCompositeMetaHash,
			"the cached predecessor is returned by value")

		originalDeployment := source.history.deployment
		source.history.deployment = func() *drwa.DeploymentIdentity { return nil }
		defer func() { source.history.deployment = originalDeployment }()
		refused, readErr := source.NativeSelectedMetaPredecessor(binding)
		require.ErrorIs(t, readErr, drwa.ErrFinalityImport,
			"a cached predecessor cannot survive withdrawal of its native owner")
		require.Nil(t, refused)
	})
	t.Run("resumed selected meta cursor rejects foreign progress", func(t *testing.T) {
		before := source.selectedMetaReplay
		defer func() { source.selectedMetaReplay = before }()
		cursor := func(nonce uint64, head []byte) *selectedMetaReplayCursor {
			return &selectedMetaReplayCursor{Version: 1, Shard: shard,
				Target: bytes.Clone(binding.Predecessor), Root: bytes.Clone(binding.Root),
				Executing: bytes.Clone(binding.Executing), ShardNonce: nonce, ShardHash: bytes.Clone(head)}
		}
		source.selectedMetaReplay = cursor(parent.GetNonce()+1, parentHash)
		partial, nonce, readErr := source.resumeSelectedMetaPredecessor(binding)
		require.ErrorIs(t, readErr, drwa.ErrFinalityImport,
			"a cursor ahead of the selected native parent cannot publish P")
		require.Nil(t, partial)
		require.Zero(t, nonce)

		source.selectedMetaReplay = cursor(parent.GetNonce(), hash.Compute("different selected parent"))
		partial, nonce, readErr = source.resumeSelectedMetaPredecessor(binding)
		require.ErrorIs(t, readErr, drwa.ErrFinalityImport,
			"an equal-nonce cursor must name the exact selected parent")
		require.Nil(t, partial)
		require.Zero(t, nonce)

		source.selectedMetaReplay = cursor(source.history.genesisNonce, source.history.genesisHash)
		source.selectedMetaReplay.saved = cursor(source.history.genesisNonce,
			hash.Compute("different authenticated replay checkpoint"))
		partial, nonce, readErr = source.resumeSelectedMetaPredecessor(binding)
		require.ErrorIs(t, readErr, drwa.ErrFinalityImport,
			"a saved cursor cannot replace the replayed native prefix")
		require.Nil(t, partial)
		require.Zero(t, nonce)
	})
	t.Run("changed selected parent discards branch-local replay", func(t *testing.T) {
		var absent *drwaFinalityEvidence
		missing, nonce, readErr := absent.selectedMetaPredecessor(binding)
		require.ErrorIs(t, readErr, drwa.ErrFinalityImport)
		require.Nil(t, missing)
		require.Zero(t, nonce)

		oldReplay, oldNeeds := source.selectedMetaReplay, source.selectedMetaNeedsResume
		oldStore := source.selectedMeta.retention.store
		defer func() {
			source.selectedMetaReplay, source.selectedMetaNeedsResume = oldReplay, oldNeeds
			source.selectedMeta.retention.store = oldStore
		}()
		for _, tc := range []struct {
			name    string
			failure error
		}{
			{"already absent", storage.ErrKeyNotFound},
			{"removal unavailable", errors.New("native replay removal unavailable")},
		} {
			t.Run(tc.name, func(t *testing.T) {
				source.selectedMetaReplay = &selectedMetaReplayCursor{Target: hash.Compute("other selected parent")}
				source.selectedMetaNeedsResume = true
				source.selectedMeta.retention.store = &c2jReplayRemoveFailure{Storer: oldStore, failure: tc.failure}
				partial, at, err := source.selectedMetaPredecessor(binding)
				require.ErrorIs(t, err, drwa.ErrFinalityImport)
				require.Nil(t, partial)
				require.Zero(t, at)
				require.Nil(t, source.selectedMetaReplay, "a changed parent discards branch-local progress")
				require.False(t, source.selectedMetaNeedsResume)
			})
		}
	})
	t.Run("invalid native mini-block cannot advance meta replay", func(t *testing.T) {
		cursor := &selectedMetaReplayCursor{MetaHash: bytes.Clone(meta1Hash), MetaNonce: meta1.Nonce}
		bad := &block.HeaderV3{ShardID: shard,
			MiniBlockHeaders: []block.MiniBlockHeader{{Hash: []byte("short")}}}
		remaining := qualEvidenceLimits().AggregateBytes
		readErr := source.advanceReplayBlock(cursor, bad, parentHash, nil, &remaining)
		require.ErrorIs(t, readErr, drwa.ErrFinalityImport)
		require.Equal(t, meta1Hash, cursor.MetaHash)
		require.Equal(t, meta1.Nonce, cursor.MetaNonce)
		require.Equal(t, qualEvidenceLimits().AggregateBytes, remaining,
			"a malformed native miniblock cannot consume the replay budget")
	})
	t.Run("readers-refuse-foreign-and-corrupt-selected-input", func(t *testing.T) {
		foreign := binding
		foreign.Shard++
		_, _, readErr := source.selectedMetaPredecessorOneRead(foreign)
		require.ErrorIs(t, readErr, drwa.ErrFinalityImport)
		_, _, readErr = source.resumeSelectedMetaPredecessor(foreign)
		require.ErrorIs(t, readErr, drwa.ErrFinalityImport)

		corrupt := selectedMetaContextRecord{Block: nil, Parent: parentHash,
			Pre: meta1Hash, Post: meta1Hash, Genesis: identity.GenesisHash(),
			Domain: identity.Domain(), Shard: shard, PreNonce: 1, PostNonce: 1}
		require.NoError(t, source.selectedMeta.save([]selectedMetaContextRecord{corrupt}))
		_, _, readErr = source.selectedMetaPredecessorOneRead(binding)
		require.ErrorIs(t, readErr, drwa.ErrFinalityImport)
		_, _, readErr = source.resumeSelectedMetaPredecessor(binding)
		require.ErrorIs(t, readErr, drwa.ErrFinalityImport)
		require.NoError(t, source.retention.store.Remove([]byte(selectedMetaContextKey)))

		oldActivation := source.history.localActivation
		t.Cleanup(func() { source.history.localActivation = oldActivation })
		activationCause := errors.New("activation unavailable")
		source.history.localActivation = func(_ uint32, round uint64) (bool, error) {
			if round == parent.GetRound() {
				return false, activationCause
			}
			return false, nil
		}
		_, _, readErr = source.selectedMetaPredecessorOneRead(binding)
		require.ErrorIs(t, readErr, drwa.ErrFinalityImport,
			"the exact selected prefix cannot be accepted without the activation observation")
		require.ErrorIs(t, readErr, activationCause)
		require.Equal(t, vm.DRWANodeLocal, vm.ClassOfDRWAError(readErr))
		source.history.localActivation = oldActivation
		oldDeployment := source.history.deployment
		calls := 0
		source.history.deployment = func() *drwa.DeploymentIdentity {
			calls++
			if calls == 3 {
				return nil
			}
			return identity
		}
		_, _, readErr = source.selectedMetaPredecessorOneRead(binding)
		require.ErrorIs(t, readErr, drwa.ErrFinalityImport,
			"withdrawn deployment identity cannot be replaced by the live native tip")
		require.GreaterOrEqual(t, calls, 3)
		source.history.deployment = oldDeployment

		oldBudget := source.history.maxBytes
		remaining := 0
		_, readErr = source.walkSelectedNativeHistory(binding, nil, nil, nil, &remaining)
		require.NoError(t, readErr)
		source.history.maxBytes = oldBudget - remaining + len(identity.Header()) + hash.Size() + len("null")
		_, _, readErr = source.selectedMetaPredecessorOneRead(binding)
		require.ErrorIs(t, readErr, drwa.ErrFinalityImport,
			"the context snapshot consumes the same single-read budget")
		source.history.maxBytes = oldBudget
		_, resultBytes, readErr := source.selectedNativeHistoryParent(source.history, binding)
		require.NoError(t, readErr)
		source.history.maxBytes = resultBytes + len(identity.Header()) + len(identity.GenesisHash()) + len("null")
		_, _, readErr = source.resumeSelectedMetaPredecessor(binding)
		require.ErrorIs(t, readErr, drwa.ErrFinalityImport,
			"resumed reads meter the context snapshot as well")
		source.history.maxBytes = oldBudget
	})
	t.Run("one-read-meters-genesis-before-context-and-keeps-context-read-cause", func(t *testing.T) {
		oldBudget := source.history.maxBytes
		defer func() { source.history.maxBytes = oldBudget }()
		remaining := 0
		_, walkErr := source.walkSelectedNativeHistory(binding, nil, nil, nil, &remaining)
		require.NoError(t, walkErr)
		used := oldBudget - remaining
		source.history.maxBytes = used + len(identity.Header()) + hash.Size()
		partial, nonce, readErr := source.selectedMetaPredecessorOneRead(binding)
		require.ErrorIs(t, readErr, drwa.ErrFinalityImport)
		require.Nil(t, partial)
		require.Zero(t, nonce)
		source.history.maxBytes = oldBudget

		oldStore := source.selectedMeta.retention.store
		defer func() { source.selectedMeta.retention.store = oldStore }()
		cause := errors.New("selected context read unavailable")
		source.selectedMeta.retention.store = &y10SelectedContextReadFailure{Storer: oldStore, failure: cause}
		partial, nonce, readErr = source.selectedMetaPredecessorOneRead(binding)
		require.ErrorIs(t, readErr, cause)
		require.Equal(t, vm.DRWANodeLocal, vm.ClassOfDRWAError(readErr))
		require.Nil(t, partial)
		require.Zero(t, nonce)
	})
	t.Run("one-read-meters-retained-meta-reference-and-bytes", func(t *testing.T) {
		oldBudget := source.history.maxBytes
		defer func() { source.history.maxBytes = oldBudget }()
		remaining := 0
		_, walkErr := source.walkSelectedNativeHistory(binding, nil, nil, nil, &remaining)
		require.NoError(t, walkErr)
		_, contextBytes, snapshotErr := source.selectedMeta.snapshot()
		require.NoError(t, snapshotErr)
		metaRaw, retainedErr := source.RetainedMetaHeader(meta1Hash)
		require.NoError(t, retainedErr)
		require.NotEmpty(t, metaRaw)
		used := oldBudget - remaining
		fixed := used + len(identity.Header()) + hash.Size() + contextBytes
		for _, tc := range []struct {
			name string
			room int
		}{
			{"reference", len(meta1Hash)},
			{"retained bytes", len(meta1Hash) + len(metaRaw) - 1},
		} {
			t.Run(tc.name, func(t *testing.T) {
				source.history.maxBytes = fixed + tc.room
				partial, nonce, readErr := source.selectedMetaPredecessorOneRead(binding)
				require.ErrorIs(t, readErr, drwa.ErrFinalityImport)
				require.Equal(t, vm.DRWANodeLocal, vm.ClassOfDRWAError(readErr))
				require.Nil(t, partial)
				require.Zero(t, nonce)
			})
		}
	})
	t.Run("one-read-refuses-selection-changed-during-context-snapshot", func(t *testing.T) {
		oldStore := source.selectedMeta.retention.store
		oldResult := chain.GetLastExecutionResult()
		defer func() {
			source.selectedMeta.retention.store = oldStore
			chain.SetLastExecutionInfo(parent, oldResult)
		}()
		changed := &block.ExecutionResult{BaseExecutionResult: &block.BaseExecutionResult{
			HeaderHash: hash.Compute("changed selected native head"), HeaderNonce: parent.GetNonce(),
			HeaderRound: parent.GetRound(), HeaderEpoch: parent.GetEpoch(), RootHash: parentRoot}}
		reads := 0
		source.selectedMeta.retention.store = &y10SelectedContextReadHook{Storer: oldStore, before: func() {
			reads++
			chain.SetLastExecutionInfo(parent, changed)
		}}
		partial, nonce, readErr := source.selectedMetaPredecessorOneRead(binding)
		require.Equal(t, 1, reads, "selection changed after native ancestry was read")
		require.ErrorIs(t, readErr, drwa.ErrFinalityImport)
		require.Equal(t, vm.DRWANodeLocal, vm.ClassOfDRWAError(readErr))
		require.Nil(t, partial)
		require.Zero(t, nonce)
	})
	t.Run("cached-predecessor-refuses-changed-native-selection", func(t *testing.T) {
		identityDigest, digestErr := source.initialNativeBindingDigest(binding)
		require.NoError(t, digestErr)
		source.initialCompositeMu.Lock()
		oldActive, oldBinding, oldMeta := source.initialCompositeActive,
			bytes.Clone(source.initialCompositeBinding), bytes.Clone(source.initialCompositeMetaHash)
		source.initialCompositeActive = true
		source.initialCompositeBinding = bytes.Clone(identityDigest)
		source.initialCompositeMetaHash = bytes.Clone(meta1Hash)
		source.initialCompositeMu.Unlock()
		oldResult := chain.GetLastExecutionResult()
		defer func() {
			chain.SetLastExecutionInfo(parent, oldResult)
			source.initialCompositeMu.Lock()
			source.initialCompositeActive = oldActive
			source.initialCompositeBinding = oldBinding
			source.initialCompositeMetaHash = oldMeta
			source.initialCompositeMu.Unlock()
		}()
		changed := &block.ExecutionResult{BaseExecutionResult: &block.BaseExecutionResult{
			HeaderHash: hash.Compute("changed cached selected head"), HeaderNonce: parent.GetNonce(),
			HeaderRound: parent.GetRound(), HeaderEpoch: parent.GetEpoch(), RootHash: parentRoot}}
		chain.SetLastExecutionInfo(parent, changed)
		prior, readErr := source.NativeSelectedMetaPredecessor(binding)
		require.ErrorIs(t, readErr, drwa.ErrFinalityImport)
		require.Equal(t, vm.DRWANodeLocal, vm.ClassOfDRWAError(readErr))
		require.Nil(t, prior, "a stale composite cache cannot publish a predecessor")
		require.Equal(t, meta1Hash, source.initialCompositeMetaHash)
	})
	t.Run("completed-cross-miniblock-advances-prefix", func(t *testing.T) {
		processed := *parent.(*block.HeaderV3)
		processed.MiniBlockHeaders = []block.MiniBlockHeader{meta2.MiniBlockHeaders[0]}
		cursor := &selectedMetaReplayCursor{Version: 1, Shard: shard,
			Genesis: identity.GenesisHash(), Domain: identity.Domain(),
			MetaHash: bytes.Clone(meta1Hash), MetaNonce: meta1.Nonce, metaHeader: meta1,
			Completed: make(map[string]map[string]bool)}
		interrupted := cloneSelectedMetaReplayCursor(cursor)
		remaining := qualEvidenceLimits().AggregateBytes
		require.NoError(t, source.advanceReplayBlock(cursor, &processed, parentHash,
			map[string]selectedMetaContextRecord{}, &remaining))
		require.Equal(t, meta2Hash, cursor.MetaHash)
		require.Equal(t, meta2.Nonce, cursor.MetaNonce)
		require.Empty(t, cursor.Completed, "completed work does not retain a partial cursor entry")
		require.Less(t, remaining, qualEvidenceLimits().AggregateBytes, "the authenticated meta read is metered")
		oldActivation := source.history.localActivation
		defer func() { source.history.localActivation = oldActivation }()
		activationCause := errors.New("activation observation unavailable")
		source.history.localActivation = func(uint32, uint64) (bool, error) {
			return false, activationCause
		}
		remaining = qualEvidenceLimits().AggregateBytes
		activationErr := source.advanceReplayBlock(interrupted, &processed, parentHash,
			map[string]selectedMetaContextRecord{}, &remaining)
		require.ErrorIs(t, activationErr, drwa.ErrFinalityImport,
			"a failed activation observation cannot publish reconstructed P")
		require.ErrorIs(t, activationErr, activationCause)
		require.Equal(t, vm.DRWANodeLocal, vm.ClassOfDRWAError(activationErr))
	})
	t.Run("selected-native-parent-completes-cross-miniblock", func(t *testing.T) {
		originalResult := chain.GetLastExecutionResult()
		replacement := *parent.(*block.HeaderV3)
		replacement.RandSeed = []byte{7}
		replacement.MiniBlockHeaders = []block.MiniBlockHeader{meta2.MiniBlockHeaders[0]}
		raw, marshalErr := mar.Marshal(&replacement)
		require.NoError(t, marshalErr)
		replacementHash := hash.Compute(string(raw))
		require.NoError(t, store.Put(dataRetriever.GetHeadersDataUnit(shard), replacementHash, raw))
		indexUnit := dataRetriever.GetHdrNonceHashDataUnit(shard)
		indexKey := converter.NewBigEndianConverter().ToByteSlice(replacement.Nonce)
		require.NoError(t, store.Put(indexUnit, indexKey, replacementHash))
		defer func() {
			chain.SetLastExecutionInfo(parent, originalResult)
			require.NoError(t, store.Put(indexUnit, indexKey, parentHash))
			source.selectedMetaReplay = nil
			source.selectedMetaNeedsResume = false
			jDropSelectedMetaCheckpoints(source) // lane J: exercise the from-genesis replay
		}()
		replacementResult := &block.ExecutionResult{BaseExecutionResult: &block.BaseExecutionResult{
			HeaderHash: replacementHash, HeaderNonce: replacement.Nonce,
			HeaderRound: replacement.Round, HeaderEpoch: replacement.Epoch, RootHash: parentRoot}}
		resultRaw, marshalErr := mar.Marshal(replacementResult)
		require.NoError(t, marshalErr)
		results, getErr := store.GetStorer(dataRetriever.ExecutionResultsUnit)
		require.NoError(t, getErr)
		require.NoError(t, results.PutInEpoch(replacementHash, resultRaw, replacement.Epoch))
		chain.SetLastExecutionInfo(&replacement, replacementResult)
		replacementChild := *child
		replacementChild.PrevHash = replacementHash
		raw, marshalErr = mar.Marshal(&replacementChild)
		require.NoError(t, marshalErr)
		replacementBinding := binding
		replacementBinding.Executing = hash.Compute(string(raw))
		replacementBinding.Predecessor = replacementHash
		actual, nonce, readErr := source.selectedMetaPredecessorOneRead(replacementBinding)
		require.NoError(t, readErr)
		require.Equal(t, meta2Hash, actual, "executed cross miniblock completes P")
		require.Equal(t, uint64(2), nonce)
		oldBudget := source.history.maxBytes
		source.history.maxBytes = 900
		defer func() { source.history.maxBytes = oldBudget }()
		for attempt := 0; attempt < 12; attempt++ {
			actual, nonce, readErr = source.selectedMetaPredecessor(replacementBinding)
			if readErr == nil {
				break
			}
			require.ErrorIs(t, readErr, drwa.ErrFinalityImport)
			require.Empty(t, actual)
		}
		require.NoError(t, readErr)
		require.Equal(t, meta2Hash, actual, "metered replay agrees with the one-read selected path")
		require.Equal(t, uint64(2), nonce)
	})
	t.Run("resume-refuses-foreign-identity-and-insufficient-read-budget", func(t *testing.T) {
		foreign := binding
		foreign.Domain = hash.Compute("foreign network domain")
		_, _, readErr := source.resumeSelectedMetaPredecessor(foreign)
		require.ErrorIs(t, readErr, drwa.ErrFinalityImport)
		_, resultBytes, readErr := source.selectedNativeHistoryParent(source.history, binding)
		require.NoError(t, readErr)
		oldBudget := source.history.maxBytes
		defer func() { source.history.maxBytes = oldBudget }()
		for _, limit := range []int{
			resultBytes,
			resultBytes + len(identity.Header()) + len(identity.GenesisHash()),
			resultBytes + len(identity.Header()) + len(identity.GenesisHash()) + len("null") + 2*hash.Size(),
		} {
			source.history.maxBytes = limit
			partial, _, err := source.resumeSelectedMetaPredecessor(binding)
			require.ErrorIs(t, err, drwa.ErrFinalityImport)
			require.Empty(t, partial, "an incomplete budget cannot publish P")
		}
	})
	t.Run("resume-refuses-pruned-native-index-and-prior-header", func(t *testing.T) {
		oldBudget := source.history.maxBytes
		source.history.maxBytes = 900
		defer func() {
			source.history.maxBytes = oldBudget
			source.selectedMetaReplay = nil
			source.selectedMetaNeedsResume = false
			jDropSelectedMetaCheckpoints(source) // lane J: exercise the from-genesis replay
			_ = source.retention.store.Remove([]byte(selectedMetaReplayKey))
		}()
		partial, _, readErr := source.resumeSelectedMetaPredecessor(binding)
		require.ErrorIs(t, readErr, drwa.ErrFinalityImport)
		require.Empty(t, partial)
		require.NotNil(t, source.selectedMetaReplay)
		require.Equal(t, uint64(1), source.selectedMetaReplay.ShardNonce)
		index, getErr := store.GetStorer(dataRetriever.GetHdrNonceHashDataUnit(shard))
		require.NoError(t, getErr)
		nonce := converter.NewBigEndianConverter()
		for _, at := range []uint64{1, 2} {
			t.Run("missing-index-"+string(rune('0'+at)), func(t *testing.T) {
				key := nonce.ToByteSlice(at)
				original, err := index.Get(key)
				require.NoError(t, err)
				require.NoError(t, index.Remove(key))
				defer func() { require.NoError(t, index.Put(key, original)) }()
				missing, _, err := source.resumeSelectedMetaPredecessor(binding)
				require.ErrorIs(t, err, drwa.ErrFinalityImport)
				require.Empty(t, missing)
			})
		}
		for _, tc := range []struct {
			name string
			at   uint64
			bad  []byte
		}{
			{"cursor-index-names-another-header", 1, hash.Compute("foreign cursor index")},
			{"next-index-has-short-hash", 2, []byte("short")},
			{"next-index-names-missing-header", 2, hash.Compute("foreign next header")},
		} {
			t.Run(tc.name, func(t *testing.T) {
				key := nonce.ToByteSlice(tc.at)
				original, err := index.Get(key)
				require.NoError(t, err)
				require.NoError(t, index.Put(key, tc.bad))
				defer func() { require.NoError(t, index.Put(key, original)) }()
				missing, at, err := source.resumeSelectedMetaPredecessor(binding)
				require.ErrorIs(t, err, drwa.ErrFinalityImport)
				require.Equal(t, vm.DRWANodeLocal, vm.ClassOfDRWAError(err))
				require.Empty(t, missing, "a corrupt selected index cannot publish P")
				require.Zero(t, at)
			})
		}
		t.Run("invalid-committed-parent-construction", func(t *testing.T) {
			original := source.history.validator
			defer func() { source.history.validator = original }()
			calls := 0
			source.history.validator = &factoryMock.HeaderValidatorStub{IsHeaderConstructionValidCalled: func(next, prior data.HeaderHandler) error {
				calls++
				require.Equal(t, source.selectedMetaReplay.ShardNonce+1, next.GetNonce())
				require.Equal(t, source.selectedMetaReplay.ShardNonce, prior.GetNonce())
				return errors.New("SYNTHETIC invalid committed ancestry")
			}}
			before := source.selectedMetaReplay.ShardNonce
			partial, at, readErr := source.resumeSelectedMetaPredecessor(binding)
			require.ErrorIs(t, readErr, drwa.ErrFinalityImport)
			require.Empty(t, partial)
			require.Zero(t, at)
			require.Equal(t, 1, calls)
			require.Equal(t, before, source.selectedMetaReplay.ShardNonce, "a refused header cannot advance replay")
		})
		headers, getErr := store.GetStorer(dataRetriever.GetHeadersDataUnit(shard))
		require.NoError(t, getErr)
		firstHash := bytes.Clone(source.selectedMetaReplay.ShardHash)
		firstRaw, getErr := headers.Get(firstHash)
		require.NoError(t, getErr)
		require.NoError(t, headers.Remove(firstHash))
		missing, _, readErr := source.resumeSelectedMetaPredecessor(binding)
		require.ErrorIs(t, readErr, drwa.ErrFinalityImport)
		require.Empty(t, missing)
		require.NoError(t, headers.Put(firstHash, firstRaw))
		actual, metaNonce, readErr := source.resumeSelectedMetaPredecessor(binding)
		require.NoError(t, readErr)
		require.Equal(t, meta1Hash, actual)
		require.Equal(t, uint64(1), metaNonce)
	})
	t.Run("metered-resume-across-restart", func(t *testing.T) {
		oldLimit := source.history.maxBytes
		source.history.maxBytes = 900
		defer func() { source.history.maxBytes = oldLimit; source.selectedMetaReplay = nil }()
		var actual []byte
		var readErr error
		attempts := 0
		for attempt := 0; attempt < 12; attempt++ {
			attempts++
			actual, _, readErr = source.selectedMetaPredecessor(binding)
			if readErr == nil {
				break
			}
			require.ErrorIs(t, readErr, drwa.ErrFinalityImport)
			if attempt == 1 {
				original, getErr := source.retention.store.Get([]byte(selectedMetaReplayKey))
				require.NoError(t, getErr)
				t.Run("displaced-selected-history-removes-progress", func(t *testing.T) {
					source.selectedMetaReplay = nil
					source.selectedMetaNeedsResume = false
					jDropSelectedMetaCheckpoints(source) // lane J: exercise the from-genesis replay
					displaced := binding
					displaced.Predecessor = hash.Compute("different selected parent")
					_, _, displacedErr := source.selectedMetaPredecessor(displaced)
					require.ErrorIs(t, displacedErr, drwa.ErrFinalityImport)
					_, getErr := source.retention.store.Get([]byte(selectedMetaReplayKey))
					require.ErrorIs(t, getErr, storage.ErrKeyNotFound,
						"displaced progress cannot survive as an authority for another path")
					require.NoError(t, source.retention.store.Put([]byte(selectedMetaReplayKey), original))
				})
				t.Run("tampered-progress-refuses", func(t *testing.T) {
					badProgress, decodeErr := source.loadReplayCursor()
					require.NoError(t, decodeErr)
					badProgress.MetaHash = hash.Compute("forged progress P")
					bad, encodeErr := json.Marshal(badProgress) // retain the old digest
					require.NoError(t, encodeErr)
					require.NoError(t, source.retention.store.Put([]byte(selectedMetaReplayKey), bad))
					source.selectedMetaReplay = nil
					source.selectedMetaNeedsResume = false
					jDropSelectedMetaCheckpoints(source) // lane J: exercise the from-genesis replay
					_, _, readErr = source.resumeSelectedMetaPredecessor(binding)
					require.ErrorIs(t, readErr, drwa.ErrFinalityImport)
					_, _, readErr = source.selectedMetaPredecessor(binding)
					require.ErrorIs(t, readErr, drwa.ErrFinalityImport)
					require.Nil(t, source.selectedMetaReplay, "bad progress is rejected before any resume")
					require.NoError(t, source.retention.store.Put([]byte(selectedMetaReplayKey), original))
				})
				t.Run("foreign-progress-refuses", func(t *testing.T) {
					progress, loadErr := source.loadReplayCursor()
					require.NoError(t, loadErr)
					progress.Domain = hash.Compute("foreign domain")
					require.NoError(t, source.saveReplayCursor(progress))
					source.selectedMetaReplay = nil
					source.selectedMetaNeedsResume = false
					jDropSelectedMetaCheckpoints(source) // lane J: exercise the from-genesis replay
					_, _, readErr = source.selectedMetaPredecessor(binding)
					require.ErrorIs(t, readErr, drwa.ErrFinalityImport)
					require.NoError(t, source.retention.store.Put([]byte(selectedMetaReplayKey), original))
				})
				t.Run("cursor-cannot-switch-executing-block", func(t *testing.T) {
					source.selectedMetaReplay = nil
					source.selectedMetaNeedsResume = false
					jDropSelectedMetaCheckpoints(source) // lane J: exercise the from-genesis replay
					foreign := binding
					foreign.Executing = hash.Compute("different executing block")
					partial, _, readErr := source.resumeSelectedMetaPredecessor(foreign)
					require.ErrorIs(t, readErr, drwa.ErrFinalityImport)
					require.Empty(t, partial)
					require.NoError(t, source.retention.store.Put([]byte(selectedMetaReplayKey), original))
					source.selectedMetaReplay = nil
					source.selectedMetaNeedsResume = false
					jDropSelectedMetaCheckpoints(source) // lane J: exercise the from-genesis replay
				})
				t.Run("saved-cursor-consumes-read-budget", func(t *testing.T) {
					source.selectedMetaReplay = nil
					source.selectedMetaNeedsResume = false
					jDropSelectedMetaCheckpoints(source) // lane J: exercise the from-genesis replay
					_, resultBytes, readErr := source.selectedNativeHistoryParent(source.history, binding)
					require.NoError(t, readErr)
					oldBudget := source.history.maxBytes
					source.history.maxBytes = resultBytes + len(identity.Header()) + len(identity.GenesisHash()) + len("null") + len(original)
					partial, _, readErr := source.resumeSelectedMetaPredecessor(binding)
					require.ErrorIs(t, readErr, drwa.ErrFinalityImport)
					require.Empty(t, partial)
					source.history.maxBytes = oldBudget
					source.selectedMetaReplay = nil
				})
				// Close and reopen the on-disk synchronous retention unit,
				// discarding the trusted in-memory cursor before authenticating
				// persisted progress and continuing.
				require.NoError(t, pins.store.Close())
				params := qualEvidenceDBConfig()
				db, reopenErr := database.NewLevelDB(filepath.Join(retentionRoot, dataRetriever.DRWAFinalityEvidenceRetentionUnit.String()),
					params.BatchDelaySeconds, params.MaxBatchSize, params.MaxOpenFiles, params.BloomFilterBitsPerKey)
				require.NoError(t, reopenErr)
				cache, cacheErr := storageunit.NewCache(storageunit.CacheConfig{Type: storageunit.LRUCache, Capacity: 1, Shards: 1})
				require.NoError(t, cacheErr)
				reopenedStore, storeErr := storageunit.NewStorageUnit(cache, db)
				require.NoError(t, storeErr)
				fixture.Cleanup(func() { _ = reopenedStore.Close() })
				reopened, reopenErr := newDRWAFinalityEvidenceRetention(reopenedStore,
					hash.Size(), pins.maxEntries, pins.maxBytes, false)
				require.NoError(t, reopenErr)
				pins = reopened
				source.retention = reopened
				source.selectedMeta.retention = reopened
				source.selectedMetaReplay = nil
				source.selectedMetaNeedsResume = false
				jDropSelectedMetaCheckpoints(source) // lane J: exercise the from-genesis replay
			}
		}
		require.NoError(t, readErr)
		require.Greater(t, attempts, 2, "the selected history exceeds one read's admitted bytes")
		require.Equal(t, meta1Hash, actual)
	})
	t.Run("N-2 pending only while the replay lags", func(t *testing.T) {
		claudeN2SelectedMetaPending(t, source, binding, meta1Hash)
	})
	t.Run("lane I item 3: every replay return is classed at its source", func(t *testing.T) {
		laneISelectedMetaReplayClasses(t, source, binding, store, parent, shard, meta1, meta1Hash, meta2, meta2Hash)
	})
	t.Run("C38 refusal-mode store-cause leads: classed by the caller", func(t *testing.T) {
		c38RefusalModeLeadClasses(t, source, binding, store, parent, shard, meta1Hash)
	})
	t.Run("completed-cursor-removal-failure-refuses-and-recovers", func(t *testing.T) {
		jDropSelectedMetaCheckpoints(source) // lane J: no forward checkpoint (from-genesis replay)
		oldLimit := source.history.maxBytes
		source.history.maxBytes = 900
		defer func() { source.history.maxBytes = oldLimit }()
		for i := 0; i < 2; i++ {
			partial, _, readErr := source.selectedMetaPredecessor(binding)
			require.ErrorIs(t, readErr, drwa.ErrFinalityImport)
			require.Empty(t, partial)
		}
		originalStore := source.retention.store
		broken := &c2jReplayRemoveFailure{Storer: originalStore, failure: errors.New("retention removal unavailable")}
		source.retention.store = broken
		defer func() { source.retention.store = originalStore }()
		partial, _, readErr := source.selectedMetaPredecessor(binding)
		require.ErrorIs(t, readErr, drwa.ErrFinalityImport)
		require.Empty(t, partial, "a failed durable cursor removal cannot publish P")
		require.NotNil(t, source.selectedMetaReplay)
		require.Equal(t, parent.GetNonce(), source.selectedMetaReplay.ShardNonce)
		broken.failure = nil
		actual, nonce, readErr := source.selectedMetaPredecessor(binding)
		require.NoError(t, readErr)
		require.Equal(t, meta1Hash, actual)
		require.Equal(t, uint64(1), nonce)
		_, readErr = originalStore.Get([]byte(selectedMetaReplayKey))
		require.ErrorIs(t, readErr, storage.ErrKeyNotFound)
	})
	t.Run("completed-checkpoint-write-failure-refuses", func(t *testing.T) {
		jDropSelectedMetaCheckpoints(source)
		oldBudget := source.history.maxBytes
		source.history.maxBytes = 900
		defer func() {
			source.history.maxBytes = oldBudget
			source.selectedMetaReplay = nil
			source.selectedMetaNeedsResume = false
			jDropSelectedMetaCheckpoints(source)
			_ = source.retention.store.Remove([]byte(selectedMetaReplayKey))
		}()
		for i := 0; i < 2; i++ {
			partial, _, readErr := source.selectedMetaPredecessor(binding)
			require.ErrorIs(t, readErr, drwa.ErrFinalityImport)
			require.Empty(t, partial)
		}
		originalStore := source.retention.store
		writeFailure := errors.New("selected checkpoint write unavailable")
		source.retention.store = &y10CheckpointPutFailure{Storer: originalStore, failure: writeFailure}
		defer func() { source.retention.store = originalStore }()
		partial, _, readErr := source.selectedMetaPredecessor(binding)
		require.ErrorIs(t, readErr, writeFailure)
		require.Equal(t, vm.DRWANodeLocal, vm.ClassOfDRWAError(readErr))
		require.Empty(t, partial, "failed checkpoint publication cannot release a selected predecessor")
		require.Nil(t, source.selectedMetaReplay)
		_, readErr = originalStore.Get([]byte(selectedMetaCheckpointLatestKey))
		require.ErrorIs(t, readErr, storage.ErrKeyNotFound)
	})
	t.Run("cursor-save-failure-refuses-and-cold-replay-recovers", func(t *testing.T) {
		jDropSelectedMetaCheckpoints(source) // lane J: no forward checkpoint (from-genesis replay)
		oldBudget := source.history.maxBytes
		source.history.maxBytes = 900
		defer func() {
			source.history.maxBytes = oldBudget
			source.selectedMetaReplay = nil
			source.selectedMetaNeedsResume = false
			jDropSelectedMetaCheckpoints(source) // lane J: exercise the from-genesis replay
			_ = source.retention.store.Remove([]byte(selectedMetaReplayKey))
		}()
		partial, _, readErr := source.resumeSelectedMetaPredecessor(binding)
		require.ErrorIs(t, readErr, drwa.ErrFinalityImport)
		require.Empty(t, partial)
		originalStore := source.retention.store
		storageFailure := errors.New("cursor write unavailable")
		broken := &c2jReplayPutFailure{Storer: originalStore, failure: storageFailure}
		source.retention.store = broken
		defer func() { source.retention.store = originalStore }()
		partial, _, readErr = source.resumeSelectedMetaPredecessor(binding)
		require.ErrorIs(t, readErr, drwa.ErrFinalityImport)
		require.ErrorIs(t, readErr, storageFailure)
		require.Empty(t, partial, "a failed progress write cannot publish P")
		source.retention.store = originalStore
		saved, readErr := source.loadReplayCursor()
		require.NoError(t, readErr)
		require.Equal(t, uint64(1), saved.ShardNonce,
			"failed write leaves only the earlier durable cursor")
		source.selectedMetaReplay = nil
		source.selectedMetaNeedsResume = false
		jDropSelectedMetaCheckpoints(source) // lane J: exercise the from-genesis replay
		var actual []byte
		for attempt := 0; attempt < 12; attempt++ {
			actual, _, readErr = source.selectedMetaPredecessor(binding)
			if readErr == nil {
				break
			}
			require.ErrorIs(t, readErr, drwa.ErrFinalityImport)
			require.Empty(t, actual)
		}
		require.NoError(t, readErr)
		require.Equal(t, meta1Hash, actual)
	})
	t.Run("original-source-prepare-and-complete", func(t *testing.T) {
		require.ErrorIs(t, source.CaptureValidatedMetaContext(child, hash.Compute("wrong block"), meta1Hash, 1), drwa.ErrFinalityImport)
		require.ErrorIs(t, source.CaptureValidatedMetaContext(child, childHash, nil, 1), drwa.ErrFinalityImport)
		require.ErrorIs(t, source.PrepareSelectedMetaContext(child, childHash, nil, 1, nil, 1), drwa.ErrFinalityImport)
		require.ErrorIs(t, source.CompleteSelectedMetaContext(child, childHash, meta1Hash, 1), drwa.ErrFinalityImport)
		oldPendingCap := source.selectedMeta.maxBytes
		source.selectedMeta.maxBytes = 3*hash.Size() + 7
		require.ErrorIs(t, source.CaptureValidatedMetaContext(child, childHash, meta1Hash, 1), drwa.ErrFinalityImport,
			"a pending selected-context lease cannot exceed its admitted storage cap")
		source.selectedMeta.maxBytes = oldPendingCap
		require.NoError(t, source.CaptureValidatedMetaContext(child, childHash, meta1Hash, 1))
		require.NoError(t, source.CaptureValidatedMetaContext(child, childHash, meta1Hash, 1))
		require.ErrorIs(t, source.CaptureValidatedMetaContext(child, childHash, meta2Hash, 2), drwa.ErrFinalityImport)
		require.ErrorIs(t, source.PrepareSelectedMetaContext(child, []byte("short"), meta1Hash, 1, meta1Hash, 1), drwa.ErrFinalityImport,
			"a proposed commit cannot bind an incomplete native block identity")
		require.ErrorIs(t, source.PrepareSelectedMetaContext(child, childHash, meta2Hash, 2, meta1Hash, 1), drwa.ErrFinalityImport,
			"commit preparation must retain the originally validated predecessor coordinate")
		oldBudget := source.history.maxBytes
		source.history.maxBytes = 1
		require.ErrorIs(t, source.PrepareSelectedMetaContext(child, childHash, meta1Hash, 1, meta1Hash, 1), drwa.ErrFinalityImport,
			"a missing authenticated predecessor cannot prepare a protected commit")
		source.history.maxBytes = oldBudget
		source.selectedMetaNeedsResume = false
		jDropSelectedMetaCheckpoints(source) // lane J: exercise the from-genesis replay
		source.selectedMetaReplay = nil
		oldCap := source.selectedMeta.maxBytes
		source.selectedMeta.maxBytes = 200
		require.ErrorIs(t, source.PrepareSelectedMetaContext(child, childHash, meta1Hash, 1, meta1Hash, 1), drwa.ErrFinalityImport,
			"a record exceeding retained storage cannot authorize the commit")
		source.selectedMeta.maxBytes = oldCap
		require.NoError(t, source.PrepareSelectedMetaContext(child, childHash, meta1Hash, 1, meta1Hash, 1))
		require.ErrorIs(t, source.CompleteSelectedMetaContext(child, childHash, meta2Hash, 2), drwa.ErrFinalityImport)
		prepared, getErr := source.retention.store.Get([]byte(selectedMetaContextKey))
		require.NoError(t, getErr)
		require.NoError(t, source.retention.store.Put([]byte(selectedMetaContextKey), []byte("{")))
		require.ErrorIs(t, source.CompleteSelectedMetaContext(child, childHash, meta1Hash, 1), drwa.ErrFinalityImport,
			"a corrupt prepared record cannot be completed")
		require.NoError(t, source.retention.store.Put([]byte(selectedMetaContextKey), prepared))
		require.NoError(t, source.CompleteSelectedMetaContext(child, childHash, meta1Hash, 1))
		got, readErr := source.selectedMeta.read(childHash, parentHash, shard)
		require.NoError(t, readErr)
		require.True(t, got.Complete)
		require.NoError(t, source.selectedMeta.save([]selectedMetaContextRecord{}))
	})

	record := selectedMetaContextRecord{Block: bytes.Clone(parentHash), Parent: bytes.Clone(parent.GetPrevHash()),
		Pre: bytes.Clone(meta1Hash), Post: bytes.Clone(meta1Hash), Genesis: identity.GenesisHash(),
		Domain: identity.Domain(), Shard: shard, PreNonce: 1, PostNonce: 1}
	t.Run("durable-record-and-cold-reopen", func(t *testing.T) {
		require.NoError(t, source.selectedMeta.prepare(record))
		require.NoError(t, source.selectedMeta.complete(record.Block, record.Parent, record.Post))
		storedRecord, readStoredErr := source.retention.store.Get([]byte(selectedMetaContextKey))
		require.NoError(t, readStoredErr)
		cursor := &selectedMetaReplayCursor{Version: 1}
		digest, digestErr := source.replayDigest(cursor)
		require.NoError(t, digestErr)
		cursor.Digest = digest
		encodedCursor, encodeErr := json.Marshal(cursor)
		require.NoError(t, encodeErr)
		originalCap := source.selectedMeta.maxBytes
		source.selectedMeta.maxBytes = max(len(storedRecord), len(encodedCursor))
		require.NoError(t, source.saveReplayCursor(cursor),
			"the cursor may replace a completed observation within the shared retained-byte cap")
		fitted, _, snapshotErr := source.selectedMeta.snapshot()
		require.NoError(t, snapshotErr)
		require.Empty(t, fitted, "only the completed observation may be evicted")
		require.NoError(t, source.retention.store.Remove([]byte(selectedMetaReplayKey)))
		source.selectedMeta.maxBytes = originalCap
		require.NoError(t, source.selectedMeta.prepare(record))
		require.NoError(t, source.selectedMeta.complete(record.Block, record.Parent, record.Post))
		source.selectedMeta.maxBytes = len(encodedCursor) - 1
		require.ErrorIs(t, source.saveReplayCursor(cursor), drwa.ErrFinalityImport,
			"a cursor that exceeds the shared retained-byte cap must be refused")
		source.selectedMeta.maxBytes = originalCap
		preserved, readErr := source.selectedMeta.read(record.Block, record.Parent, record.Shard)
		require.NoError(t, readErr)
		require.True(t, preserved.Complete, "a refused cursor must retain the completed observation")
		// Reconstruct the owner from encoded storage, discarding all in-memory
		// record state as a persisted node restart does.
		reopened, reopenErr := newDRWAFinalityEvidenceRetention(pins.store, hash.Size(), pins.maxEntries, pins.maxBytes, false)
		require.NoError(t, reopenErr)
		source.retention = reopened
		source.selectedMeta = &selectedMetaContextHistory{retention: reopened, maxBytes: qualEvidenceLimits().AggregateBytes}
		actual, _, readErr := source.selectedMetaPredecessor(binding)
		require.NoError(t, readErr)
		require.Equal(t, meta1Hash, actual)
	})

	t.Run("hostile-stale-and-wrong-shard-record", func(t *testing.T) {
		original, _, readErr := source.selectedMeta.snapshot()
		require.NoError(t, readErr)
		require.Len(t, original, 1)
		for _, change := range []func(*selectedMetaContextRecord){
			func(r *selectedMetaContextRecord) { r.Pre = bytes.Clone(meta2Hash) },
			func(r *selectedMetaContextRecord) { r.Shard++ },
		} {
			bad := original[0]
			change(&bad)
			require.NoError(t, source.selectedMeta.save([]selectedMetaContextRecord{bad}))
			_, _, readErr = source.selectedMetaPredecessorOneRead(binding)
			require.ErrorIs(t, readErr, drwa.ErrFinalityImport,
				"one-read reconstruction must reject a conflicting selected commit record")
			_, _, readErr = source.selectedMetaPredecessor(binding)
			require.ErrorIs(t, readErr, drwa.ErrFinalityImport)
		}
		require.NoError(t, source.selectedMeta.save(original))
	})

	t.Run("hostile-pruned-reference-and-over-limit", func(t *testing.T) {
		oldEntries := source.retention.entries
		oldStorage := source.storage
		meta2Raw, marshalErr := mar.Marshal(meta2)
		require.NoError(t, marshalErr)
		filtered := make([]finalityEvidencePin, 0, len(oldEntries))
		for _, pin := range oldEntries {
			if !bytes.Equal(pin.Hash, meta2Hash) {
				filtered = append(filtered, pin)
			}
		}
		source.retention.entries = filtered
		durable := &qualDurableReplayStorage{StorageService: store, available: true,
			get: func(unit dataRetriever.UnitType, key []byte) ([]byte, error) {
				if unit == dataRetriever.MetaBlockUnit && bytes.Equal(key, meta2Hash) {
					return bytes.Clone(meta2Raw), nil
				}
				return store.Get(unit, key)
			}}
		source.storage = durable
		source.selectedMetaReplay = nil
		source.selectedMetaNeedsResume = false
		jDropSelectedMetaCheckpoints(source) // lane J: exercise the from-genesis replay
		archived, archiveErr := source.RetainedMetaHeader(meta2Hash)
		require.NoError(t, archiveErr, "the durable archive must supply the pruned native meta header")
		require.Equal(t, meta2Raw, archived)
		oneRead, _, oneErr := source.selectedMetaPredecessorOneRead(binding)
		require.NoError(t, oneErr, "the complete selected prefix must replay from the archive")
		require.Equal(t, meta1Hash, oneRead)
		var actual []byte
		var readErr error
		for attempt := 0; attempt < 12; attempt++ {
			actual, _, readErr = source.selectedMetaPredecessor(binding)
			if readErr == nil {
				break
			}
			require.ErrorIs(t, readErr, drwa.ErrFinalityImport)
			require.Empty(t, actual, "incomplete archive replay cannot publish P")
		}
		require.NoError(t, readErr)
		require.Equal(t, meta1Hash, actual,
			"full-depth replay uses the authenticated archive after window pruning")
		durable.available = false
		// Lane J: without this node's forward checkpoint (OQ-1 (B)) the replay
		// needs the pruned record again.
		jDropSelectedMetaCheckpoints(source)
		_, _, readErr = source.selectedMetaPredecessor(binding)
		require.ErrorIs(t, readErr, drwa.ErrFinalityImport)
		source.retention.entries = oldEntries
		source.storage = oldStorage
		source.selectedMetaReplay = nil
		source.selectedMetaNeedsResume = false
		jDropSelectedMetaCheckpoints(source) // lane J: exercise the from-genesis replay
		oldLimit := source.history.maxBytes
		source.history.maxBytes = len(parentHash) + 1
		_, _, readErr = source.selectedMetaPredecessor(binding)
		require.ErrorIs(t, readErr, drwa.ErrFinalityImport)
		source.history.maxBytes = oldLimit
	})

	t.Run("selected-reorg-replacement", func(t *testing.T) {
		// A different native block at the same height selects a different P;
		// the older record remains present but has no authority on this path.
		meta3 := &block.MetaBlock{Nonce: 2, Round: 3, Epoch: 0, PrevHash: meta1Hash,
			PrevRandSeed: meta1.RandSeed, RandSeed: []byte{4}, ChainID: metaGenesis.ChainID,
			SoftwareVersion: []byte("fixture"), RootHash: genesisRoot}
		raw, marshalErr := mar.Marshal(meta3)
		require.NoError(t, marshalErr)
		meta3Hash := hash.Compute(string(raw))
		retain(meta3, meta3Hash)
		replacement := *parent.(*block.HeaderV3)
		replacement.RandSeed = []byte{9}
		replacement.MetaBlockHashes = [][]byte{meta3Hash}
		raw, marshalErr = mar.Marshal(&replacement)
		require.NoError(t, marshalErr)
		replacementHash := hash.Compute(string(raw))
		require.NoError(t, store.Put(dataRetriever.GetHeadersDataUnit(shard), replacementHash, raw))
		require.NoError(t, store.Put(dataRetriever.GetHdrNonceHashDataUnit(shard), converter.NewBigEndianConverter().ToByteSlice(replacement.Nonce), replacementHash))
		result := &block.ExecutionResult{BaseExecutionResult: &block.BaseExecutionResult{
			HeaderHash: replacementHash, HeaderNonce: replacement.Nonce, HeaderRound: replacement.Round,
			HeaderEpoch: replacement.Epoch, RootHash: parentRoot}}
		resultRaw, marshalErr := mar.Marshal(result)
		require.NoError(t, marshalErr)
		results, getErr := store.GetStorer(dataRetriever.ExecutionResultsUnit)
		require.NoError(t, getErr)
		require.NoError(t, results.PutInEpoch(replacementHash, resultRaw, replacement.Epoch))
		chain.SetLastExecutionInfo(&replacement, result)
		replacementChild := *child
		replacementChild.PrevHash = replacementHash
		raw, marshalErr = mar.Marshal(&replacementChild)
		require.NoError(t, marshalErr)
		replacementBinding := binding
		replacementBinding.Executing = hash.Compute(string(raw))
		replacementBinding.Predecessor = replacementHash
		require.NoError(t, source.verifySelectedNativeHistory(replacementBinding, nil), "native replacement path")
		oneRead, _, oneErr := source.selectedMetaPredecessorOneRead(replacementBinding)
		require.NoError(t, oneErr, "single-read replacement replay")
		require.Equal(t, meta3Hash, oneRead)
		actual, nonce, readErr := source.selectedMetaPredecessor(replacementBinding)
		if readErr != nil {
			require.ErrorIs(t, readErr, drwa.ErrFinalityImport, "discard displaced progress before replacement proof")
			actual, nonce, readErr = source.selectedMetaPredecessor(replacementBinding)
		}
		require.NoError(t, readErr)
		require.Equal(t, meta3Hash, actual)
		require.Equal(t, uint64(2), nonce)
		_, _, readErr = source.selectedMetaPredecessor(binding)
		require.ErrorIs(t, readErr, drwa.ErrFinalityImport)
	})
}
