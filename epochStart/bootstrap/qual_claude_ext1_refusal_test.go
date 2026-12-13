package bootstrap

import (
	"context"
	"encoding/json"
	"testing"
	"time"

	"github.com/multiversx/mx-chain-core-go/core"
	"github.com/multiversx/mx-chain-core-go/data"
	"github.com/multiversx/mx-chain-core-go/data/block"
	"github.com/multiversx/mx-chain-go/epochStart"
	"github.com/multiversx/mx-chain-go/process"
	"github.com/multiversx/mx-chain-go/sharding/nodesCoordinator"
	epochStartMocks "github.com/multiversx/mx-chain-go/testscommon/bootstrapMocks/epochStart"
	"github.com/stretchr/testify/require"
)

// Labelled synthetic meta headers. The historical E-2 request and its checks
// are the native bootstrap's own (syncDRWAOlderEpochStart); only the content
// that the native header synchronizer hands back differs per case.
func TestQualClaudeEXT1HistoryHeaderContentRefusals(t *testing.T) {
	cc, crypto := createComponentsForEpochStart()
	e, err := NewEpochStartBootstrap(createMockEpochStartBootstrapArgs(cc, crypto))
	require.NoError(t, err)
	marsh, hasher := cc.InternalMarshalizer(), cc.Hasher()
	hash := func(h data.HeaderHandler) []byte {
		raw, err := core.CalculateHash(marsh, hasher, h)
		require.NoError(t, err)
		return raw
	}
	startData := func() []block.EpochStartShardData { return []block.EpochStartShardData{{ShardID: 0}} }
	// chain links previous (E-1) to older (E-2) and current (E) to previous.
	chain := func(older *block.MetaBlock) (*block.MetaBlock, *block.MetaBlock) {
		previous := &block.MetaBlock{Nonce: 20, Epoch: 2, EpochStart: block.EpochStart{
			LastFinalizedHeaders: startData(), Economics: block.Economics{PrevEpochStartHash: hash(older)}}}
		current := &block.MetaBlock{Nonce: 30, Epoch: 3, EpochStart: block.EpochStart{
			LastFinalizedHeaders: startData(), Economics: block.Economics{PrevEpochStartHash: hash(previous)}}}
		return previous, current
	}
	older := &block.MetaBlock{Nonce: 10, Epoch: 1, EpochStart: block.EpochStart{LastFinalizedHeaders: startData()}}
	olderHash := hash(older)
	previous, current := chain(older)

	original := &nodesCoordinator.NodesCoordinatorRegistry{CurrentEpoch: 3, EpochsConfig: map[string]*nodesCoordinator.EpochValidators{"2": {}, "3": {}}}
	e.nodesConfig = original
	handler := e.nodesConfigHandler
	before, err := marsh.Marshal(original)
	require.NoError(t, err)
	assertUnchanged := func(t *testing.T) {
		t.Helper()
		require.Same(t, original, e.nodesConfig)
		after, err := marsh.Marshal(e.nodesConfig)
		require.NoError(t, err)
		require.Equal(t, before, after)
		require.Equal(t, handler, e.nodesConfigHandler)
	}

	var served map[string]data.HeaderHandler
	requests := 0
	e.headersSyncer = &epochStartMocks.HeadersByHashSyncerStub{
		SyncMissingHeadersByHashCalled: func(shards []uint32, hashes [][]byte, _ context.Context) error {
			requests++
			require.Equal(t, []uint32{core.MetachainShardId}, shards)
			require.Len(t, hashes, 1)
			return nil
		},
		GetHeadersCalled: func() (map[string]data.HeaderHandler, error) { return served, nil },
	}
	use := func(prev, cur *block.MetaBlock, headers map[string]data.HeaderHandler) {
		e.prevEpochStartMeta, e.epochStartMeta, served, requests = prev, cur, headers, 0
	}
	// Both the native E-2 read and the whole historical completion refuse,
	// and the completion publishes nothing.
	refused := func(t *testing.T, want error, wantRequests int) {
		t.Helper()
		got, err := e.syncDRWAOlderEpochStart(time.Second)
		require.ErrorIs(t, err, want)
		require.Nil(t, got)
		require.Equal(t, wantRequests, requests)
		assertUnchanged(t)

		beforeCompletionRequests := requests
		blocks, err := e.completeDRWAShardHistory(2, []drwaBootstrapPeerSource{{timeout: time.Second}})
		require.ErrorIs(t, err, want)
		require.Nil(t, blocks)
		require.Equal(t, wantRequests, requests-beforeCompletionRequests)
		assertUnchanged(t)
	}

	t.Run("control: genuine linked E-2", func(t *testing.T) {
		use(previous, current, map[string]data.HeaderHandler{string(olderHash): older})
		got, err := e.syncDRWAOlderEpochStart(time.Second)
		require.NoError(t, err)
		require.Same(t, older, got)
		require.Equal(t, 1, requests)
		assertUnchanged(t)
	})

	t.Run("previous header is not epoch start", func(t *testing.T) {
		plain := &block.MetaBlock{Epoch: 2, Nonce: 20}
		cur := current.ShallowClone().(*block.MetaBlock)
		cur.EpochStart.Economics.PrevEpochStartHash = hash(plain)
		use(plain, cur, map[string]data.HeaderHandler{string(olderHash): older})
		refused(t, epochStart.ErrNotEpochStartBlock, 0)
	})
	t.Run("previous header has wrong epoch", func(t *testing.T) {
		wrong := previous.ShallowClone().(*block.MetaBlock)
		wrong.Epoch = 1
		require.True(t, wrong.IsStartOfEpochBlock())
		cur := current.ShallowClone().(*block.MetaBlock)
		cur.EpochStart.Economics.PrevEpochStartHash = hash(wrong)
		use(wrong, cur, map[string]data.HeaderHandler{string(olderHash): older})
		refused(t, epochStart.ErrNotEpochStartBlock, 0)
	})
	t.Run("historical header entry is typed nil", func(t *testing.T) {
		var unavailable *block.MetaBlock
		use(previous, current, map[string]data.HeaderHandler{string(olderHash): unavailable})
		refused(t, epochStart.ErrMissingHeader, 1)
	})
	t.Run("E-2 content altered under its hash", func(t *testing.T) {
		tampered := older.ShallowClone().(*block.MetaBlock)
		tampered.Nonce = 11
		require.True(t, tampered.IsStartOfEpochBlock())
		require.Equal(t, older.Epoch, tampered.Epoch)
		require.NotEqual(t, olderHash, hash(tampered))
		use(previous, current, map[string]data.HeaderHandler{string(olderHash): tampered})
		refused(t, process.ErrBlockHashDoesNotMatch, 1)
	})
	t.Run("E-1 content altered, link from E broken", func(t *testing.T) {
		tampered := previous.ShallowClone().(*block.MetaBlock)
		tampered.Nonce = 21
		require.True(t, tampered.IsStartOfEpochBlock())
		require.Equal(t, previous.Epoch, tampered.Epoch)
		require.Equal(t, olderHash, tampered.EpochStart.Economics.PrevEpochStartHash)
		use(tampered, current, map[string]data.HeaderHandler{string(olderHash): older})
		// Refused before the E-2 request is made.
		refused(t, process.ErrBlockHashDoesNotMatch, 0)
	})
	t.Run("E-2 hash-linked but not start of epoch", func(t *testing.T) {
		plain := &block.MetaBlock{Nonce: 10, Epoch: 1}
		require.False(t, plain.IsStartOfEpochBlock())
		prev, cur := chain(plain)
		use(prev, cur, map[string]data.HeaderHandler{string(hash(plain)): plain})
		refused(t, epochStart.ErrNotEpochStartBlock, 1)
	})
	t.Run("E-2 hash-linked start of epoch with the wrong epoch", func(t *testing.T) {
		wrong := &block.MetaBlock{Nonce: 10, Epoch: 0, EpochStart: block.EpochStart{LastFinalizedHeaders: startData()}}
		require.True(t, wrong.IsStartOfEpochBlock())
		prev, cur := chain(wrong)
		use(prev, cur, map[string]data.HeaderHandler{string(hash(wrong)): wrong})
		refused(t, epochStart.ErrNotEpochStartBlock, 1)
	})
}

// The range check pairs the persisted anchor, the selected meta epoch and the
// stored registry coordinate. Every epoch the later presence checks read is
// present, so each refusal here is the range check's own, unwrapped error.
func TestQualClaudeEXT1LocalRegistryRangeRefusals(t *testing.T) {
	registry := &nodesCoordinator.NodesCoordinatorRegistry{EpochsConfig: map[string]*nodesCoordinator.EpochValidators{}}
	for _, epoch := range []string{"0", "1", "2", "3", "4", "5", "6"} {
		registry.EpochsConfig[epoch] = &nodesCoordinator.EpochValidators{}
	}
	e := &epochStartBootstrap{nodesConfig: registry}
	set := func(anchor, selected, stored uint32) {
		e.drwaPersistedAnchor, e.baseData.lastEpoch, registry.CurrentEpoch = anchor, selected, stored
	}
	set(3, 4, 4)
	require.NoError(t, e.checkDRWALocalRegistry())
	require.NoError(t, e.checkDRWALocalRegistryForAnchor(4))
	for _, tc := range []struct {
		name                     string
		anchor, selected, stored uint32
	}{
		{"anchor after selected", 4, 3, 3},
		{"stored before anchor", 3, 4, 2},
		{"stored after selected", 3, 4, 5},
	} {
		t.Run(tc.name, func(t *testing.T) {
			set(tc.anchor, tc.selected, tc.stored)
			before, err := json.Marshal(registry)
			require.NoError(t, err)
			beforeEpoch := registry.CurrentEpoch
			assertUnchanged := func() {
				t.Helper()
				require.Same(t, registry, e.nodesConfig)
				require.Len(t, registry.EpochsConfig, 7)
				require.Equal(t, beforeEpoch, registry.CurrentEpoch)
				after, err := json.Marshal(e.nodesConfig)
				require.NoError(t, err)
				require.Equal(t, before, after)
			}
			require.Equal(t, epochStart.ErrMissingNodesConfigForBootstrapEpoch, e.checkDRWALocalRegistry())
			assertUnchanged()
			require.Equal(t, epochStart.ErrMissingNodesConfigForBootstrapEpoch, e.checkDRWALocalRegistryForAnchor(tc.anchor))
			assertUnchanged()
			// A corrected local coordinate on the same registry remains
			// usable; the adjacent valid coordinates are read-only.
			for _, valid := range [][3]uint32{{3, 3, 3}, {3, 4, 3}, {3, 4, 4}} {
				set(valid[0], valid[1], valid[2])
				before, err = json.Marshal(registry)
				require.NoError(t, err)
				beforeEpoch = registry.CurrentEpoch
				require.NoError(t, e.checkDRWALocalRegistry())
				assertUnchanged()
				require.NoError(t, e.checkDRWALocalRegistryForAnchor(valid[0]))
				assertUnchanged()
			}
		})
	}
	t.Run("selected two epochs after anchor checks the complete local range", func(t *testing.T) {
		set(2, 4, 3)
		full, err := json.Marshal(registry)
		require.NoError(t, err)
		require.NoError(t, e.checkDRWALocalRegistry())
		require.NotNil(t, e.drwaOldestEpoch)
		require.EqualValues(t, 1, *e.drwaOldestEpoch)
		after, err := json.Marshal(registry)
		require.NoError(t, err)
		require.Equal(t, full, after)

		predecessor := registry.EpochsConfig["1"]
		delete(registry.EpochsConfig, "1")
		incomplete, err := json.Marshal(registry)
		require.NoError(t, err)
		require.EqualError(t, e.checkDRWALocalRegistry(), "nodes coordinator config missing for resolved bootstrap epoch: epoch 1")
		after, err = json.Marshal(registry)
		require.NoError(t, err)
		require.Equal(t, incomplete, after)
		registry.EpochsConfig["1"] = predecessor
	})

	set(3, 4, 4)
	require.NoError(t, e.checkDRWALocalRegistry())
}
