package track_test

import (
	"testing"

	"github.com/multiversx/mx-chain-core-go/core"
	"github.com/multiversx/mx-chain-core-go/data"
	"github.com/multiversx/mx-chain-core-go/data/block"
	"github.com/multiversx/mx-chain-go/common"
	"github.com/multiversx/mx-chain-go/process/mock"
	"github.com/multiversx/mx-chain-go/process/track"
	"github.com/multiversx/mx-chain-go/storage"
	"github.com/multiversx/mx-chain-go/testscommon"
	"github.com/multiversx/mx-chain-go/testscommon/cache"
	dataRetrieverMock "github.com/multiversx/mx-chain-go/testscommon/dataRetriever"
	"github.com/stretchr/testify/require"
)

func TestDRWAOriginalGenerationMiniBlockTrackerFencesCopiedPoolCallback(t *testing.T) {
	var received func([]byte, interface{})
	pool := createDataPool().(*dataRetrieverMock.PoolsHolderStub)
	pool.MiniBlocksCalled = func() storage.Cacher {
		return &cache.CacherStub{RegisterHandlerCalled: func(callback func([]byte, interface{})) { received = callback }}
	}
	var confirmed func(uint32, []data.HeaderHandler, [][]byte)
	tracker := &mock.BlockTrackerMock{RegisterFinalMetachainHeadersHandlerCalled: func(callback func(uint32, []data.HeaderHandler, [][]byte)) {
		confirmed = callback
	}}
	var work common.StartupWork
	var whitelisted [][][]byte
	whitelist := &testscommon.WhiteListHandlerStub{AddCalled: func(keys [][]byte) { whitelisted = append(whitelisted, keys) }}
	_, err := track.NewMiniBlockTrackWithStartupWork(pool, tracker, mock.NewMultipleShardsCoordinatorMock(), whitelist, &work)
	require.NoError(t, err)
	require.NotNil(t, received)
	require.NotNil(t, confirmed)
	confirmed(core.MetachainShardId, []data.HeaderHandler{&block.MetaBlock{Nonce: 7, ShardInfo: []block.ShardData{{
		ShardID: 1, ShardMiniBlockHeaders: []block.MiniBlockHeader{
			{Hash: []byte("admitted"), SenderShardID: 1, ReceiverShardID: 0, Type: block.TxBlock},
			{Hash: []byte("late"), SenderShardID: 1, ReceiverShardID: 0, Type: block.TxBlock},
		},
	}}}}, nil)
	received([]byte("admitted"), &block.MiniBlock{SenderShardID: 1, ReceiverShardID: 0, Type: block.TxBlock, TxHashes: [][]byte{[]byte("tx1")}})
	require.NotEmpty(t, whitelisted)
	before := len(whitelisted)
	work.Fence()
	work.Wait()
	received([]byte("late"), &block.MiniBlock{SenderShardID: 1, ReceiverShardID: 0, Type: block.TxBlock, TxHashes: [][]byte{[]byte("tx2")}})
	require.Len(t, whitelisted, before)
}
