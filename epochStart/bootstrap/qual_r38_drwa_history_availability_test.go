package bootstrap

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/multiversx/mx-chain-core-go/core"
	"github.com/multiversx/mx-chain-core-go/data"
	"github.com/multiversx/mx-chain-core-go/data/block"
	"github.com/multiversx/mx-chain-go/epochStart"
	"github.com/multiversx/mx-chain-go/process"
	"github.com/multiversx/mx-chain-go/sharding/nodesCoordinator"
	epochStartMocks "github.com/multiversx/mx-chain-go/testscommon/bootstrapMocks/epochStart"
	"github.com/multiversx/mx-chain-go/testscommon/cryptoMocks"
	dataRetrieverMock "github.com/multiversx/mx-chain-go/testscommon/dataRetriever"
	"github.com/multiversx/mx-chain-go/testscommon/marshallerMock"
	"github.com/stretchr/testify/require"
)

func TestQualR38DRWAShardHistoryUnavailableNativeInputs(t *testing.T) {
	cc, crypto := createComponentsForEpochStart()
	e, err := NewEpochStartBootstrap(createMockEpochStartBootstrapArgs(cc, crypto))
	require.NoError(t, err)
	older := &block.MetaBlock{Epoch: 1, EpochStart: block.EpochStart{
		LastFinalizedHeaders: []block.EpochStartShardData{{ShardID: 0}},
	}}
	olderHash, err := core.CalculateHash(cc.InternalMarshalizer(), cc.Hasher(), older)
	require.NoError(t, err)
	previous := &block.MetaBlock{Epoch: 2, EpochStart: block.EpochStart{
		LastFinalizedHeaders: []block.EpochStartShardData{{ShardID: 0}},
		Economics:            block.Economics{PrevEpochStartHash: olderHash},
	}}
	previousHash, err := core.CalculateHash(cc.InternalMarshalizer(), cc.Hasher(), previous)
	require.NoError(t, err)
	current := &block.MetaBlock{Epoch: 3, EpochStart: block.EpochStart{
		LastFinalizedHeaders: []block.EpochStartShardData{{ShardID: 0}},
		Economics:            block.Economics{PrevEpochStartHash: previousHash},
	}}
	original := &nodesCoordinator.NodesCoordinatorRegistry{CurrentEpoch: 3, EpochsConfig: map[string]*nodesCoordinator.EpochValidators{"2": {}, "3": {}}}
	e.nodesConfig = original
	e.epochStartMeta = current
	e.prevEpochStartMeta = previous
	before, err := cc.InternalMarshalizer().Marshal(original)
	require.NoError(t, err)

	assertUnchanged := func(t *testing.T) {
		t.Helper()
		require.Same(t, original, e.nodesConfig)
		after, err := cc.InternalMarshalizer().Marshal(e.nodesConfig)
		require.NoError(t, err)
		require.Equal(t, before, after)
	}
	t.Run("missing previous native header", func(t *testing.T) {
		e.prevEpochStartMeta = nil
		_, err := e.syncDRWAOlderEpochStart(time.Second)
		require.ErrorIs(t, err, epochStart.ErrNotEpochStartBlock)
		e.prevEpochStartMeta = previous
		assertUnchanged(t)
	})
	t.Run("missing native synchronizer", func(t *testing.T) {
		e.headersSyncer = nil
		_, err := e.syncDRWAOlderEpochStart(time.Second)
		require.ErrorIs(t, err, epochStart.ErrNilHeadersSyncer)
		assertUnchanged(t)
	})
	nativeIO := errors.New("native encoder unavailable")
	marsh := cc.InternalMarshalizer()
	t.Run("native encoder fails before requesting", func(t *testing.T) {
		cc.IntMarsh = &marshallerMock.MarshalizerStub{MarshalCalled: func(interface{}) ([]byte, error) { return nil, nativeIO }}
		_, err := e.syncDRWAOlderEpochStart(time.Second)
		require.ErrorIs(t, err, nativeIO)
		cc.IntMarsh = marsh
		assertUnchanged(t)
	})
	e.headersSyncer = &epochStartMocks.HeadersByHashSyncerStub{
		SyncMissingHeadersByHashCalled: func(shards []uint32, hashes [][]byte, _ context.Context) error {
			require.Equal(t, []uint32{core.MetachainShardId}, shards)
			require.Equal(t, [][]byte{olderHash}, hashes)
			return nil
		},
		GetHeadersCalled: func() (map[string]data.HeaderHandler, error) {
			return map[string]data.HeaderHandler{string(olderHash): older}, nil
		},
	}
	t.Run("native encoder fails on returned header", func(t *testing.T) {
		cc.IntMarsh = &marshallerMock.MarshalizerStub{MarshalCalled: func(obj interface{}) ([]byte, error) {
			if obj == older {
				return nil, nativeIO
			}
			return marsh.Marshal(obj)
		}}
		_, err := e.syncDRWAOlderEpochStart(time.Second)
		require.ErrorIs(t, err, nativeIO)
		cc.IntMarsh = marsh
		assertUnchanged(t)
	})
	t.Run("native historical header available", func(t *testing.T) {
		got, err := e.syncDRWAOlderEpochStart(time.Second)
		require.NoError(t, err)
		require.Same(t, older, got)
		assertUnchanged(t)
	})
	t.Run("native request service unavailable", func(t *testing.T) {
		e.dataPool = dataRetrieverMock.NewPoolsHolderMock()
		e.requestHandler = nil
		blocks, err := e.completeDRWAShardHistory(2, []drwaBootstrapPeerSource{{timeout: time.Second}})
		require.ErrorIs(t, err, process.ErrNilRequestHandler)
		require.Nil(t, blocks)
		assertUnchanged(t)
	})
	t.Run("native key service unavailable", func(t *testing.T) {
		crypto.PubKey = &cryptoMocks.PublicKeyStub{ToByteArrayStub: func() ([]byte, error) { return nil, nativeIO }}
		blocks, err := e.completeDRWAShardHistory(2, []drwaBootstrapPeerSource{{timeout: time.Second}})
		require.ErrorIs(t, err, nativeIO)
		require.Nil(t, blocks)
		assertUnchanged(t)
	})
	t.Run("missing historical coordinate", func(t *testing.T) {
		// Incomplete native header data is an availability error.
		incomplete := &block.MetaBlock{Epoch: 2, EpochStart: block.EpochStart{LastFinalizedHeaders: []block.EpochStartShardData{{ShardID: 0}}}}
		h, err := core.CalculateHash(marsh, cc.Hasher(), incomplete)
		require.NoError(t, err)
		linked := current.ShallowClone().(*block.MetaBlock)
		linked.EpochStart.Economics.PrevEpochStartHash = h
		e.epochStartMeta, e.prevEpochStartMeta = linked, incomplete
		_, err = e.syncDRWAOlderEpochStart(time.Second)
		require.ErrorIs(t, err, process.ErrNilPreviousBlockHash)
		assertUnchanged(t)
	})
}
