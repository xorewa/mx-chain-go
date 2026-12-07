package preprocess

import (
	"errors"
	"testing"

	"github.com/multiversx/mx-chain-core-go/core"
	"github.com/multiversx/mx-chain-core-go/data"
	"github.com/multiversx/mx-chain-core-go/data/block"
	"github.com/multiversx/mx-chain-core-go/data/rewardTx"
	"github.com/multiversx/mx-chain-go/dataRetriever"
	"github.com/multiversx/mx-chain-go/process"
	"github.com/multiversx/mx-chain-go/storage"
	"github.com/multiversx/mx-chain-go/testscommon"
	"github.com/multiversx/mx-chain-go/testscommon/cache"
	storageStubs "github.com/multiversx/mx-chain-go/testscommon/storage"
	"github.com/stretchr/testify/require"
)

func TestOrdinaryRewardBlockStopsWhenWorkCannotComplete(t *testing.T) {
	t.Parallel()
	failure := errors.New("reward persistence failed")
	for _, tc := range []struct {
		name                string
		ready, present      bool
		processingErr, want error
		calls               int
	}{
		{"time ended", false, true, nil, process.ErrTimeIsOut, 0},
		{"reward not yet in pool", true, false, nil, process.ErrMissingTransaction, 0},
		{"reward persistence failure", true, true, failure, failure, 1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			args := createDefaultRewardsProcessorArgs(initDataPool())
			calls := 0
			tx := &rewardTx.RewardTx{}
			args.RewardProcessor = &testscommon.RewardTxProcessorMock{ProcessRewardTransactionCalled: func(r *rewardTx.RewardTx) error { require.Same(t, tx, r); calls++; return tc.processingErr }}
			rtp, err := NewRewardTxPreprocessor(args)
			require.NoError(t, err)
			hashes := [][]byte{[]byte("reward")}
			if tc.present {
				rtp.AddTxs(hashes, []data.TransactionHandler{tx})
			}
			mb := &block.MiniBlock{TxHashes: hashes, ReceiverShardID: 1, SenderShardID: core.MetachainShardId, Type: block.RewardsBlock}
			hash, err := core.CalculateHash(rtp.marshalizer, rtp.hasher, mb)
			require.NoError(t, err)
			body := &block.Body{MiniBlocks: []*block.MiniBlock{mb}}
			header := &block.Header{MiniBlockHeaders: []block.MiniBlockHeader{{Hash: hash, TxCount: 1}}}
			require.ErrorIs(t, rtp.ProcessBlockTransactions(header, body, func() bool { return tc.ready }), tc.want)
			require.Equal(t, tc.calls, calls)
		})
	}
}

func TestOrdinaryRewardRestorationReportsStorageError(t *testing.T) {
	t.Parallel()
	failure := errors.New("reward store unavailable")
	args := createDefaultRewardsProcessorArgs(initDataPool())
	args.Store = &storageStubs.ChainStorerStub{GetAllCalled: func(unit dataRetriever.UnitType, keys [][]byte) (map[string][]byte, error) {
		require.Equal(t, dataRetriever.RewardTransactionUnit, unit)
		require.Equal(t, [][]byte{[]byte("reward")}, keys)
		return nil, failure
	}}
	rtp, err := NewRewardTxPreprocessor(args)
	require.NoError(t, err)
	mb := &block.MiniBlock{TxHashes: [][]byte{[]byte("reward")}, Type: block.RewardsBlock, SenderShardID: core.MetachainShardId, ReceiverShardID: 1}
	cache := cache.NewCacherMock()
	count, err := rtp.RestoreBlockDataIntoPools(&block.Body{MiniBlocks: []*block.MiniBlock{mb}}, cache)
	require.ErrorIs(t, err, failure)
	require.Zero(t, count)
	require.Zero(t, cache.Len())
}

func TestOrdinaryRewardMiniBlockRespectsResourceLimits(t *testing.T) {
	t.Parallel()
	failure := errors.New("reward write unavailable")
	for _, tc := range []struct {
		name                   string
		haveTime, full, exists bool
		processingErr, want    error
		calls                  int
	}{
		{"missing reward", true, false, false, nil, process.ErrNilRewardTransaction, 0},
		{"time ended", false, false, true, nil, process.ErrTimeIsOut, 0},
		{"block limit", true, true, true, nil, process.ErrMaxBlockSizeReached, 0},
		{"processing error", true, false, true, failure, failure, 1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			args := createDefaultRewardsProcessorArgs(initDataPool())
			calls := 0
			tx := &rewardTx.RewardTx{}
			args.RewardProcessor = &testscommon.RewardTxProcessorMock{ProcessRewardTransactionCalled: func(r *rewardTx.RewardTx) error { require.Same(t, tx, r); calls++; return tc.processingErr }}
			rewardPool := cache.NewCacherMock()
			args.DataPool = &testscommon.ShardedDataStub{ShardDataStoreCalled: func(id string) storage.Cacher {
				require.Equal(t, process.ShardCacherIdentifier(core.MetachainShardId, 1), id)
				return rewardPool
			}}
			args.BlockSizeComputation = &testscommon.BlockSizeComputationStub{IsMaxBlockSizeWithoutThrottleReachedCalled: func(int, int) bool { return tc.full }}
			rtp, err := NewRewardTxPreprocessor(args)
			require.NoError(t, err)
			hashes := [][]byte{[]byte("reward")}
			if tc.exists {
				rewardPool.Put(hashes[0], tx, tx.Size())
			}
			mb := &block.MiniBlock{TxHashes: hashes, ReceiverShardID: 1, SenderShardID: core.MetachainShardId, Type: block.RewardsBlock}
			info := &testscommon.PreProcessorExecutionInfoHandlerMock{GetNumOfCrossInterMbsAndTxsCalled: getNumOfCrossInterMbsAndTxsZero}
			_, idx, _, err := rtp.ProcessMiniBlock(mb, func() bool { return tc.haveTime }, haveAdditionalTimeFalse, false, false, -1, info, process.GasProcessingPolicy{})
			require.ErrorIs(t, err, tc.want)
			require.Equal(t, -1, idx)
			require.Equal(t, tc.calls, calls)
		})
	}
}

func TestOrdinaryRewardRestorationRequiresBodyAndDestination(t *testing.T) {
	t.Parallel()
	args := createDefaultRewardsProcessorArgs(initDataPool())
	rtp, err := NewRewardTxPreprocessor(args)
	require.NoError(t, err)
	count, err := rtp.RestoreBlockDataIntoPools(nil, cache.NewCacherMock())
	require.ErrorIs(t, err, process.ErrNilBlockBody)
	require.Zero(t, count)
	count, err = rtp.RestoreBlockDataIntoPools(&block.Body{}, nil)
	require.ErrorIs(t, err, process.ErrNilMiniBlockPool)
	require.Zero(t, count)
	count, err = rtp.RestoreBlockDataIntoPools(&block.Body{MiniBlocks: []*block.MiniBlock{{Type: block.TxBlock}}}, cache.NewCacherMock())
	require.NoError(t, err)
	require.Zero(t, count)
}
