package preprocess

import (
	"testing"

	"github.com/multiversx/mx-chain-core-go/data/block"
	"github.com/multiversx/mx-chain-core-go/data/rewardTx"
	"github.com/multiversx/mx-chain-core-go/data/transaction"
	"github.com/multiversx/mx-chain-go/process"
	"github.com/multiversx/mx-chain-go/process/mock"
	"github.com/multiversx/mx-chain-go/storage"
	"github.com/multiversx/mx-chain-go/testscommon"
	"github.com/multiversx/mx-chain-go/testscommon/cache"
	"github.com/stretchr/testify/require"
)

func TestDep2StandardMiniBlockLookupAndBounds(t *testing.T) {
	args := createDefaultTransactionsProcessorArgs()
	txs, err := NewTransactionPreprocessor(args)
	require.NoError(t, err)
	hash := []byte("ordinary transfer")
	mb := &block.MiniBlock{Type: block.TxBlock, SenderShardID: 1, ReceiverShardID: 0, TxHashes: [][]byte{hash}}
	items, err := txs.computeTxsFromMiniBlock(mb, &processedIndexes{indexOfLastTxProcessed: 1, indexOfLastTxProcessedByProposer: 0}, true)
	require.ErrorIs(t, err, process.ErrIndexIsOutOfBound)
	require.Nil(t, items)
	pi := &processedIndexes{indexOfLastTxProcessed: -1, indexOfLastTxProcessedByProposer: 0}
	items, err = txs.computeTxsFromMiniBlock(mb, pi, true)
	require.ErrorIs(t, err, process.ErrMissingTransaction)
	require.Nil(t, items)
	txs.AddTxForCurrentBlock(hash, &rewardTx.RewardTx{}, 1, 0)
	items, err = txs.computeTxsFromMiniBlock(mb, pi, true)
	require.ErrorIs(t, err, process.ErrWrongTypeAssertion)
	require.Nil(t, items)
}

func TestDep2StandardMiniBlockAdmissionLimits(t *testing.T) {
	ready := func() bool { return true }
	hash := []byte("ordinary transfer")
	mb := &block.MiniBlock{Type: block.TxBlock, SenderShardID: 1, ReceiverShardID: 0, TxHashes: [][]byte{hash}}
	for _, mode := range []string{"invalid index", "missing data", "capacity", "hash unavailable"} {
		t.Run(mode, func(t *testing.T) {
			args := createDefaultTransactionsProcessorArgs()
			args.ShardCoordinator = createAddressShardCoordinator()
			tx := &transaction.Transaction{SndAddr: []byte{1}, RcvAddr: []byte{0}}
			args.DataPool = &testscommon.ShardedDataStub{ShardDataStoreCalled: func(string) storage.Cacher {
				if mode == "missing data" {
					return nil
				}
				return &cache.CacherStub{PeekCalled: func(key []byte) (interface{}, bool) { require.Equal(t, hash, key); return tx, true }}
			}}
			args.BlockSizeComputation = &testscommon.BlockSizeComputationStub{IsMaxBlockSizeWithoutThrottleReachedCalled: func(mbs, txs int) bool {
				require.Equal(t, 1, mbs)
				require.Equal(t, 1, txs)
				return mode == "capacity"
			}}
			args.Marshalizer = &mock.MarshalizerMock{Fail: mode == "hash unavailable"}
			p, err := NewTransactionPreprocessor(args)
			require.NoError(t, err)
			last := -1
			if mode == "invalid index" {
				last = 0
			}
			got, i, done, err := p.ProcessMiniBlock(mb, ready, ready, false, false, last, nil, process.GasProcessingPolicy{})
			switch mode {
			case "invalid index":
				require.ErrorIs(t, err, process.ErrIndexIsOutOfBound)
			case "missing data":
				require.ErrorIs(t, err, process.ErrNilTransactionPool)
			case "capacity":
				require.ErrorIs(t, err, process.ErrMaxBlockSizeReached)
			default:
				require.Error(t, err)
			}
			require.Nil(t, got)
			require.Equal(t, last, i)
			require.False(t, done)
		})
	}
}
