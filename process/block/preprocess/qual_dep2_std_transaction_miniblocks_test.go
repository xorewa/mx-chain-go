package preprocess

import (
	"testing"

	"github.com/multiversx/mx-chain-core-go/data/block"
	"github.com/multiversx/mx-chain-core-go/data/rewardTx"
	"github.com/multiversx/mx-chain-go/common"
	"github.com/multiversx/mx-chain-go/process"
	"github.com/multiversx/mx-chain-go/storage"
	"github.com/multiversx/mx-chain-go/testscommon"
	"github.com/multiversx/mx-chain-go/testscommon/cache"
	"github.com/multiversx/mx-chain-go/testscommon/enableEpochsHandlerMock"
	"github.com/stretchr/testify/require"
)

func TestDep2StandardTxPoolUnavailable(t *testing.T) {
	mb := &block.MiniBlock{Type: block.TxBlock, SenderShardID: 1, ReceiverShardID: 0, TxHashes: [][]byte{[]byte("ordinary tx")}}
	for _, tc := range []struct {
		name  string
		store storage.Cacher
		time  bool
		want  error
	}{
		{"absent shard cache", nil, true, process.ErrNilTransactionPool},
		{"time exhausted", &cache.CacherStub{}, false, process.ErrTimeIsOut},
		{"absent transaction", &cache.CacherStub{PeekCalled: func([]byte) (interface{}, bool) { return nil, false }}, true, process.ErrNilTransaction},
		{"unrelated reward type", &cache.CacherStub{PeekCalled: func([]byte) (interface{}, bool) { return &rewardTx.RewardTx{}, true }}, true, process.ErrWrongTypeAssertion},
	} {
		t.Run(tc.name, func(t *testing.T) {
			args := createDefaultTransactionsProcessorArgs()
			args.DataPool = &testscommon.ShardedDataStub{ShardDataStoreCalled: func(id string) storage.Cacher {
				require.Equal(t, process.ShardCacherIdentifier(1, 0), id)
				return tc.store
			}}
			txs, err := NewTransactionPreprocessor(args)
			require.NoError(t, err)
			items, hashes, err := txs.getAllTxsFromMiniBlock(mb, func() bool { return tc.time }, func() bool { return false })
			require.ErrorIs(t, err, tc.want)
			require.Nil(t, items)
			require.Nil(t, hashes)
		})
	}
}

func TestDep2StandardValidatorScheduleEmptyBlock(t *testing.T) {
	args := createDefaultTransactionsProcessorArgs()
	args.EnableEpochsHandler = enableEpochsHandlerMock.NewEnableEpochsHandlerStub(common.ScheduledMiniBlocksFlag)
	txs, err := NewTransactionPreprocessor(args)
	require.NoError(t, err)
	stuck := func(uint32) bool { t.Fatal("empty block must not query a destination"); return true }
	maxSize := func(int, int) bool { t.Fatal("empty block must not consume capacity"); return true }
	noTime := func() bool { return false }
	haveTime := func() bool { return true }
	empty := &block.Body{}
	got, err := txs.createAndProcessScheduledMiniBlocksFromMeAsValidator(empty, haveTime, noTime, stuck, maxSize, nil, []byte("test seed"), true)
	require.NoError(t, err)
	require.Empty(t, got)
	got, err = txs.createAndProcessScheduledMiniBlocksFromMeAsValidator(empty, noTime, noTime, stuck, maxSize, nil, []byte("test seed"), true)
	require.ErrorIs(t, err, process.ErrTimeIsOut)
	require.Nil(t, got)
	got, err = txs.createAndProcessScheduledMiniBlocksFromMeAsValidator(nil, haveTime, noTime, stuck, maxSize, nil, nil, true)
	require.ErrorIs(t, err, process.ErrNilBlockBody)
	require.Nil(t, got)

	args.EnableEpochsHandler = enableEpochsHandlerMock.NewEnableEpochsHandlerStub()
	disabled, err := NewTransactionPreprocessor(args)
	require.NoError(t, err)
	got, err = disabled.createAndProcessScheduledMiniBlocksFromMeAsValidator(empty, haveTime, noTime, stuck, maxSize, nil, nil, true)
	require.NoError(t, err)
	require.Empty(t, got)
}

func TestDep2StandardTxBodyAndKindChecks(t *testing.T) {
	txs, err := NewTransactionPreprocessor(createDefaultTransactionsProcessorArgs())
	require.NoError(t, err)
	ready := func() bool { return true }
	header := &block.HeaderV3{}
	require.ErrorIs(t, txs.processTxsFromMe(header, nil, ready, nil), process.ErrNilBlockBody)
	require.ErrorIs(t, txs.processTxsToMe(header, nil, ready), process.ErrNilBlockBody)
	require.ErrorIs(t, txs.processTxsToMe(nil, &block.Body{}, ready), process.ErrNilHeaderHandler)
	items, err := txs.computeTxsToMe(header, nil)
	require.ErrorIs(t, err, process.ErrNilBlockBody)
	require.Nil(t, items)
	self := txs.shardCoordinator.SelfId()
	items, err = txs.computeTxsToMe(header, &block.Body{MiniBlocks: []*block.MiniBlock{{Type: block.RewardsBlock, SenderShardID: self + 1, ReceiverShardID: self}, {Type: block.TxBlock, SenderShardID: self, ReceiverShardID: self}}})
	require.NoError(t, err)
	require.Empty(t, items)
	items, err = txs.computeTxsToMe(header, &block.Body{MiniBlocks: []*block.MiniBlock{{Type: block.InvalidBlock, SenderShardID: self + 1, ReceiverShardID: self}}})
	require.ErrorIs(t, err, process.ErrInvalidMiniBlockType)
	require.Nil(t, items)
	hashes, last, done, err := txs.ProcessMiniBlock(&block.MiniBlock{Type: block.RewardsBlock}, ready, ready, false, false, -1, nil, process.GasProcessingPolicy{})
	require.ErrorIs(t, err, process.ErrWrongTypeInMiniBlock)
	require.Nil(t, hashes)
	require.Equal(t, -1, last)
	require.False(t, done)
}
