package preprocess

import (
	"errors"
	"testing"
	"time"

	"github.com/multiversx/mx-chain-core-go/core"
	"github.com/multiversx/mx-chain-core-go/data/block"
	"github.com/multiversx/mx-chain-core-go/data/transaction"
	"github.com/multiversx/mx-chain-go/common"
	"github.com/multiversx/mx-chain-go/dataRetriever"
	"github.com/multiversx/mx-chain-go/process"
	"github.com/multiversx/mx-chain-go/state"
	"github.com/multiversx/mx-chain-go/testscommon"
	"github.com/multiversx/mx-chain-go/testscommon/cache"
	"github.com/multiversx/mx-chain-go/testscommon/enableEpochsHandlerMock"
	"github.com/multiversx/mx-chain-go/testscommon/marshallerMock"
	"github.com/multiversx/mx-chain-go/testscommon/storage"
	"github.com/stretchr/testify/require"
)

func TestR24ValidatorInfoRestoreFailure(t *testing.T) {
	fault := errors.New("synthetic unavailable validator data")
	mb := &block.MiniBlock{Type: block.PeerBlock, SenderShardID: core.MetachainShardId, ReceiverShardID: core.AllShardId, TxHashes: [][]byte{[]byte("hash")}}
	body := &block.Body{MiniBlocks: []*block.MiniBlock{mb}}
	for _, stage := range []string{"storage", "decode", "marshal"} {
		t.Run(stage, func(t *testing.T) {
			args := createDefaultValidatorInfoPreProcessorArgs(initDataPool())
			args.EnableEpochsHandler = enableEpochsHandlerMock.NewEnableEpochsHandlerStub(common.RefactorPeersMiniBlocksFlag)
			args.Store = &storage.ChainStorerStub{GetAllCalled: func(unit dataRetriever.UnitType, keys [][]byte) (map[string][]byte, error) {
				require.Equal(t, dataRetriever.UnsignedTransactionUnit, unit)
				require.Equal(t, mb.TxHashes, keys)
				if stage == "storage" {
					return nil, fault
				}
				return map[string][]byte{"hash": []byte("record")}, nil
			}}
			args.Marshalizer = &marshallerMock.MarshalizerStub{
				UnmarshalCalled: func(_ interface{}, _ []byte) error {
					if stage == "decode" {
						return fault
					}
					return nil
				},
				MarshalCalled: func(_ interface{}) ([]byte, error) { return nil, fault },
			}
			p, err := NewValidatorInfoPreprocessor(args)
			require.NoError(t, err)
			pool := cache.NewCacherMock()
			n, err := p.RestoreBlockDataIntoPools(nil, pool)
			require.ErrorIs(t, err, process.ErrNilBlockBody)
			require.Zero(t, n)
			n, err = p.RestoreBlockDataIntoPools(body, nil)
			require.ErrorIs(t, err, process.ErrNilMiniBlockPool)
			require.Zero(t, n)
			n, err = p.RestoreBlockDataIntoPools(body, pool)
			require.ErrorIs(t, err, fault)
			require.Zero(t, n)
		})
	}
}

func TestR24ValidatorInfoOrdinaryContract(t *testing.T) {
	args := createDefaultValidatorInfoPreProcessorArgs(initDataPool())
	args.BlockSizeComputation = &testscommon.BlockSizeComputationStub{IsMaxBlockSizeWithoutThrottleReachedCalled: func(mb, tx int) bool {
		require.Equal(t, 1, mb)
		require.Equal(t, 1, tx)
		return true
	}}
	p, err := NewValidatorInfoPreprocessor(args)
	require.NoError(t, err)
	mb := &block.MiniBlock{Type: block.PeerBlock, SenderShardID: core.MetachainShardId, ReceiverShardID: core.AllShardId, TxHashes: [][]byte{[]byte("hash")}}
	hashes, index, rollback, err := p.ProcessMiniBlock(mb, nil, nil, false, false, -1, nil, process.GasProcessingPolicy{})
	require.ErrorIs(t, err, process.ErrMaxBlockSizeReached)
	require.Nil(t, hashes)
	require.Equal(t, -1, index)
	require.False(t, rollback)
	require.NoError(t, p.IsDataPrepared(0, func() time.Duration { return time.Second }))
	require.Zero(t, p.RequestBlockTransactions(&block.Body{}))
	txs, missing := p.GetTransactionsAndRequestMissingForMiniBlock(mb)
	require.Empty(t, txs)
	require.Zero(t, missing)
	selected, txs, err := p.SelectOutgoingTransactions(1, 1, func() bool { return true })
	require.NoError(t, err)
	require.Empty(t, selected)
	require.Empty(t, txs)
	created, err := p.CreateAndProcessMiniBlocks(func() bool { return true }, nil)
	require.NoError(t, err)
	require.Empty(t, created)
	require.NoError(t, p.ProcessBlockTransactions(&block.Header{}, &block.Body{}, func() bool { return true }))
	p.validatorsInfoForBlock.AddTransaction([]byte("previous-round"), &transaction.Transaction{}, 0, 0)
	_, ok := p.validatorsInfoForBlock.GetTxInfoByHash([]byte("previous-round"))
	require.True(t, ok)
	p.CreateBlockStarted()
	_, ok = p.validatorsInfoForBlock.GetTxInfoByHash([]byte("previous-round"))
	require.False(t, ok)
	require.Empty(t, p.GetAllCurrentUsedTxs())
	require.False(t, p.IsInterfaceNil())
}

func TestR24ValidatorInfoSaveSkipsUnavailableSerialization(t *testing.T) {
	fault := errors.New("synthetic unavailable serializer or storage")
	args := createDefaultValidatorInfoPreProcessorArgs(initDataPool())
	args.DataPool = &testscommon.ShardedDataStub{SearchFirstDataCalled: func(key []byte) (interface{}, bool) { return &state.ShardValidatorInfo{PublicKey: key}, true }}
	puts := 0
	args.Marshalizer = &marshallerMock.MarshalizerStub{MarshalCalled: func(v interface{}) ([]byte, error) {
		info := v.(*state.ShardValidatorInfo)
		if string(info.PublicKey) == "bad" {
			return nil, fault
		}
		return info.PublicKey, nil
	}}
	args.Store = &storage.ChainStorerStub{PutCalled: func(unit dataRetriever.UnitType, key, value []byte) error {
		require.Equal(t, dataRetriever.UnsignedTransactionUnit, unit)
		require.Equal(t, key, value)
		puts++
		return fault
	}}
	p, err := NewValidatorInfoPreprocessor(args)
	require.NoError(t, err)
	require.NoError(t, p.SaveTxsToStorage(&block.Body{MiniBlocks: []*block.MiniBlock{{Type: block.PeerBlock, TxHashes: [][]byte{[]byte("bad"), []byte("valid")}}}}))
	require.Equal(t, 1, puts)
}

func TestR24ValidatorInfoPoolRemovalOnlyPeers(t *testing.T) {
	args := createDefaultValidatorInfoPreProcessorArgs(initDataPool())
	removed := 0
	args.DataPool = &testscommon.ShardedDataStub{RemoveSetOfDataFromPoolCalled: func(keys [][]byte, cacheID string) {
		require.Equal(t, [][]byte{[]byte("peer")}, keys)
		require.Equal(t, process.ShardCacherIdentifier(core.MetachainShardId, core.AllShardId), cacheID)
		removed++
	}}
	p, err := NewValidatorInfoPreprocessor(args)
	require.NoError(t, err)
	require.NoError(t, p.RemoveTxsFromPools(&block.Body{MiniBlocks: []*block.MiniBlock{
		{Type: block.TxBlock, TxHashes: [][]byte{[]byte("ordinary")}},
		{Type: block.PeerBlock, SenderShardID: core.MetachainShardId, ReceiverShardID: core.AllShardId, TxHashes: [][]byte{[]byte("peer")}},
	}}, nil))
	require.Equal(t, 1, removed)
}
