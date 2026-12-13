package bootstrap

import (
	"errors"
	"testing"

	"github.com/multiversx/mx-chain-core-go/core"
	"github.com/multiversx/mx-chain-core-go/data/block"
	"github.com/multiversx/mx-chain-go/common"
	"github.com/multiversx/mx-chain-go/dataRetriever"
	"github.com/multiversx/mx-chain-go/epochStart/mock"
	storageFactory "github.com/multiversx/mx-chain-go/storage/factory"
	epochStartMocks "github.com/multiversx/mx-chain-go/testscommon/bootstrapMocks/epochStart"
	"github.com/multiversx/mx-chain-go/testscommon/marshallerMock"
	"github.com/stretchr/testify/require"
	"github.com/syndtr/goleveldb/leveldb"
)

func TestQualX59MetaBootstrapPublication(t *testing.T) {
	build := func(t *testing.T) *epochStartBootstrap {
		t.Helper()
		e, _, anchor, _ := x31FullDepthSource(t, 9, 7, 1, 0)
		paths, err := storageFactory.CreatePathManagerFromSinglePathString(t.TempDir())
		require.NoError(t, err)
		e.coreComponentsHolder.(*mock.CoreComponentsMock).PathHdl = paths
		anchorHash, err := core.CalculateHash(e.coreComponentsHolder.InternalMarshalizer(), e.coreComponentsHolder.Hasher(), anchor)
		require.NoError(t, err)
		e.epochStartMeta = &block.MetaBlock{Epoch: 9, Nonce: 90, Round: 90, RootHash: common.EmptyTrieHash,
			ValidatorStatsRootHash: common.EmptyTrieHash,
			EpochStart:             block.EpochStart{LastFinalizedHeaders: []block.EpochStartShardData{{ShardID: 0, HeaderHash: anchorHash}}}}
		e.prevEpochStartMeta = &block.MetaBlock{Epoch: 8, Nonce: 80, Round: 80}
		e.syncedHeaders[string(anchorHash)] = anchor
		e.miniBlocksSyncer = &epochStartMocks.PendingMiniBlockSyncHandlerStub{}
		return e
	}
	t.Run("committed", func(t *testing.T) {
		e := build(t)
		require.NoError(t, e.requestAndProcessForMeta(nil))
		metaHash, err := core.CalculateHash(e.coreComponentsHolder.InternalMarshalizer(), e.coreComponentsHolder.Hasher(), e.epochStartMeta)
		require.NoError(t, err)
		history, err := leveldb.OpenFile(e.coreComponentsHolder.PathHandler().PathForStatic("all", "DRWAReplayHistory"), nil)
		require.NoError(t, err)
		defer func() { require.NoError(t, history.Close()) }()
		recorded, err := history.Get(append([]byte{byte(dataRetriever.MetaBlockUnit)}, metaHash...), nil)
		require.NoError(t, err)
		want, err := e.coreComponentsHolder.InternalMarshalizer().Marshal(e.epochStartMeta)
		require.NoError(t, err)
		require.Equal(t, want, recorded)
		requireNoPendingDRWABatch(t, history)
	})
	t.Run("peer encode failure", func(t *testing.T) {
		e := build(t)
		codec := e.coreComponentsHolder.InternalMarshalizer()
		failure := errors.New("injected peer encoding failure")
		e.coreComponentsHolder.(*mock.CoreComponentsMock).IntMarsh = &marshallerMock.MarshalizerStub{MarshalCalled: func(value interface{}) ([]byte, error) {
			if _, ok := value.(*block.MiniBlock); ok {
				return nil, failure
			}
			return codec.Marshal(value)
		}}
		err := e.requestAndProcessForMeta([]*block.MiniBlock{{Type: block.PeerBlock}})
		require.ErrorIs(t, err, failure)
	})
}

func requireNoPendingDRWABatch(t *testing.T, history *leveldb.DB) {
	t.Helper()
	iter := history.NewIterator(nil, nil)
	defer iter.Release()
	if iter.Seek([]byte{0xfe}) {
		require.NotEqual(t, byte(0xfe), iter.Key()[0], "native snapshot committed but archive batch remains staged")
	}
	require.NoError(t, iter.Error())
}
