package preprocess

import (
	"math/big"
	"testing"
	"time"

	"github.com/multiversx/mx-chain-core-go/core"
	"github.com/multiversx/mx-chain-core-go/data/block"
	"github.com/multiversx/mx-chain-core-go/data/rewardTx"
	"github.com/multiversx/mx-chain-core-go/data/smartContractResult"
	"github.com/multiversx/mx-chain-core-go/data/transaction"
	"github.com/multiversx/mx-chain-go/process"
	"github.com/multiversx/mx-chain-go/storage"
	"github.com/multiversx/mx-chain-go/testscommon"
	"github.com/multiversx/mx-chain-go/testscommon/cache"
	"github.com/stretchr/testify/require"
)

func TestDep2StandardResultBlockFiltering(t *testing.T) {
	args := createDefaultSmartContractProcessorArgs(initDataPool())
	scr, err := NewSmartContractResultPreprocessor(args)
	require.NoError(t, err)
	self := scr.shardCoordinator.SelfId()
	ready := func() bool { return true }
	h := &block.HeaderV3{}
	require.ErrorIs(t, scr.ProcessBlockTransactions(h, nil, ready), process.ErrNilBlockBody)
	require.ErrorIs(t, scr.ProcessBlockTransactions(nil, &block.Body{}, ready), process.ErrNilBlockHeader)
	body := &block.Body{MiniBlocks: []*block.MiniBlock{
		{Type: block.TxBlock, SenderShardID: self + 1, ReceiverShardID: self},
		{Type: block.SmartContractResultBlock, SenderShardID: self, ReceiverShardID: self},
		{Type: block.SmartContractResultBlock, SenderShardID: self + 1, ReceiverShardID: self + 2},
	}}
	require.NoError(t, scr.ProcessBlockTransactions(h, body, ready))
	hash := []byte("ordinary result")
	cross := &block.Body{MiniBlocks: []*block.MiniBlock{{Type: block.SmartContractResultBlock, SenderShardID: self + 1, ReceiverShardID: self, TxHashes: [][]byte{hash}}}}
	require.ErrorIs(t, scr.ProcessBlockTransactions(h, cross, func() bool { return false }), process.ErrTimeIsOut)
	require.ErrorIs(t, scr.ProcessBlockTransactions(h, cross, ready), process.ErrMissingTransaction)
	scr.scrForBlock.AddTransaction(hash, &transaction.Transaction{}, self+1, self)
	require.ErrorIs(t, scr.ProcessBlockTransactions(h, cross, ready), process.ErrWrongTypeAssertion)
	require.ErrorIs(t, scr.SaveTxsToStorage(nil), process.ErrNilBlockBody)
	require.ErrorIs(t, scr.RemoveTxsFromPools(nil, nil), process.ErrNilTxBlockBody)
}

func TestDep2StandardResultPoolReadback(t *testing.T) {
	args := createDefaultSmartContractProcessorArgs(initDataPool())
	actual := &smartContractResult.SmartContractResult{Value: big.NewInt(7), Nonce: 2}
	present := []byte("ordinary result")
	missing := []byte("missing ordinary result")
	mb := &block.MiniBlock{Type: block.SmartContractResultBlock, SenderShardID: 1, ReceiverShardID: 0, TxHashes: [][]byte{present, missing}}
	var absent bool
	args.DataPool = &testscommon.ShardedDataStub{ShardDataStoreCalled: func(string) storage.Cacher {
		if absent {
			return nil
		}
		return &cache.CacherStub{PeekCalled: func(key []byte) (interface{}, bool) {
			if string(key) == string(present) {
				return actual, true
			}
			return nil, false
		}}
	}, SearchFirstDataCalled: func([]byte) (interface{}, bool) { return nil, false }}
	requests := 0
	args.OnRequestTransaction = func(shard uint32, hashes [][]byte) {
		requests++
		require.Equal(t, uint32(1), shard)
		require.Equal(t, [][]byte{missing}, hashes)
	}
	scr, err := NewSmartContractResultPreprocessor(args)
	require.NoError(t, err)
	items, n := scr.GetTransactionsAndRequestMissingForMiniBlock(mb)
	require.Equal(t, 1, n)
	require.Equal(t, 1, requests)
	require.Len(t, items, 1)
	require.Same(t, actual, items[0])
	wrong := *mb
	wrong.Type = block.TxBlock
	items, n = scr.GetTransactionsAndRequestMissingForMiniBlock(&wrong)
	require.Zero(t, n)
	require.Empty(t, items)
	require.Equal(t, 1, requests)
	xs, hashes, err := scr.getAllScrsFromMiniBlock(mb, func() bool { return false })
	require.ErrorIs(t, err, process.ErrTimeIsOut)
	require.Nil(t, xs)
	require.Nil(t, hashes)
	absent = true
	xs, hashes, err = scr.getAllScrsFromMiniBlock(mb, func() bool { return true })
	require.ErrorIs(t, err, process.ErrNilUTxDataPool)
	require.Nil(t, xs)
	require.Nil(t, hashes)
}

func TestDep2StandardRewardRequestLifecycle(t *testing.T) {
	args := createDefaultRewardsProcessorArgs(initDataPool())
	actual := &rewardTx.RewardTx{Value: big.NewInt(3)}
	present := []byte("ordinary present reward")
	missing := []byte("ordinary missing reward")
	mb := &block.MiniBlock{Type: block.RewardsBlock, SenderShardID: core.MetachainShardId, ReceiverShardID: 0, TxHashes: [][]byte{present, missing}}
	absent := false
	args.DataPool = &testscommon.ShardedDataStub{ShardDataStoreCalled: func(string) storage.Cacher {
		if absent {
			return nil
		}
		return &cache.CacherStub{PeekCalled: func(key []byte) (interface{}, bool) {
			if string(key) == string(present) {
				return actual, true
			}
			return nil, false
		}}
	}}
	requests := make(chan [][]byte, 3)
	args.OnRequestTransaction = func(shard uint32, hashes [][]byte) {
		if shard == core.MetachainShardId {
			requests <- hashes
		}
	}
	rtp, err := NewRewardTxPreprocessor(args)
	require.NoError(t, err)
	items, n := rtp.GetTransactionsAndRequestMissingForMiniBlock(nil)
	require.Nil(t, items)
	require.Zero(t, n)
	items, n = rtp.GetTransactionsAndRequestMissingForMiniBlock(mb)
	require.Equal(t, 1, n)
	require.Len(t, items, 1)
	require.Same(t, actual, items[0])
	require.Equal(t, [][]byte{missing}, <-requests)
	wrong := *mb
	wrong.Type = block.TxBlock
	items, n = rtp.GetTransactionsAndRequestMissingForMiniBlock(&wrong)
	require.Empty(t, items)
	require.Zero(t, n)

	require.Equal(t, 1, rtp.RequestBlockTransactions(&block.Body{MiniBlocks: []*block.MiniBlock{&wrong, mb}}))
	select {
	case hashes := <-requests:
		require.Equal(t, [][]byte{missing}, hashes)
	case <-time.After(time.Second):
		t.Fatal("missing reward not requested")
	}
	require.True(t, rtp.rewardTxsForBlock.HasMissingTransactions())
	rtp.receivedRewardTransaction(missing, "wrong object type")
	require.True(t, rtp.rewardTxsForBlock.HasMissingTransactions())
	reward := &rewardTx.RewardTx{Value: big.NewInt(5)}
	rtp.receivedRewardTransaction(missing, reward)
	require.False(t, rtp.rewardTxsForBlock.HasMissingTransactions())
	info, found := rtp.rewardTxsForBlock.GetTxInfoByHash(missing)
	require.True(t, found)
	require.Same(t, reward, info.Tx)
	// Drain the native delivery notification.
	select {
	case <-rtp.rewardTxsForBlock.(*txsForBlock).chRcvAllTxs:
	case <-time.After(time.Second):
		t.Fatal("missing completion notification")
	}

	absent = true
	xs, hashes, err := rtp.getAllRewardTxsFromMiniBlock(mb, func() bool { return true })
	require.ErrorIs(t, err, process.ErrNilRewardTxDataPool)
	require.Nil(t, xs)
	require.Nil(t, hashes)
	require.ErrorIs(t, rtp.SaveTxsToStorage(nil), process.ErrNilBlockBody)
	require.ErrorIs(t, rtp.RemoveTxsFromPools(nil, nil), process.ErrNilTxBlockBody)
}
