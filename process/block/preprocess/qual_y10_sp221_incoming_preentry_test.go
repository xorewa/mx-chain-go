package preprocess

import (
	"errors"
	"math/big"
	"testing"

	"github.com/multiversx/mx-chain-core-go/core"
	"github.com/multiversx/mx-chain-core-go/data/block"
	"github.com/multiversx/mx-chain-core-go/data/rewardTx"
	"github.com/multiversx/mx-chain-core-go/data/smartContractResult"
	"github.com/multiversx/mx-chain-core-go/data/transaction"
	vmcommon "github.com/multiversx/mx-chain-vm-common-go"
	"github.com/stretchr/testify/require"

	"github.com/multiversx/mx-chain-go/common/holders"
	"github.com/multiversx/mx-chain-go/process"
	"github.com/multiversx/mx-chain-go/state"
	"github.com/multiversx/mx-chain-go/storage"
	"github.com/multiversx/mx-chain-go/testscommon"
	"github.com/multiversx/mx-chain-go/testscommon/cache"
	"github.com/multiversx/mx-chain-go/txcache"
	"github.com/multiversx/mx-chain-go/vm"
)

// A failed incoming revert may be swallowed by the coordinator before it
// chooses another preprocessor. Each native entry must refuse that store.
func TestQualY10SP221IncomingPreprocessorsRefuseLatchedStore(t *testing.T) {
	for _, kind := range []string{"transaction", "SCR", "reward"} {
		t.Run(kind, func(t *testing.T) {
			store := qualSP221NewStore(t, true)
			store.credit(t, qualSP221Marker, 5)
			require.ErrorIs(t, store.RevertToSnapshot(0), state.ErrSnapshotValueOutOfBounds)
			calls := 0
			var receiver process.PreProcessor
			var mb *block.MiniBlock
			var err error
			switch kind {
			case "SCR":
				args, got, _ := qualDRWASCRReceiverArgs(t)
				mb = got
				args.Accounts = store
				args.ScrProcessor = &testscommon.TxProcessorMock{ProcessSmartContractResultCalled: func(*smartContractResult.SmartContractResult) (vmcommon.ReturnCode, error) {
					calls++
					return vmcommon.Ok, nil
				}}
				receiver, err = NewSmartContractResultPreprocessor(args)
			case "transaction":
				_, got, entries := qualDRWASCRReceiverArgs(t)
				mb = got
				mb.Type = block.TxBlock
				mb.SenderShardID = 0
				for _, hash := range mb.TxHashes {
					entries[string(hash)] = &transaction.Transaction{Value: big.NewInt(0)}
				}
				args := createDefaultTransactionsProcessorArgs()
				args.Accounts = store
				args.DataPool = &testscommon.ShardedDataStub{ShardDataStoreCalled: func(string) storage.Cacher {
					return &cache.CacherStub{PeekCalled: func(hash []byte) (interface{}, bool) { v, ok := entries[string(hash)]; return v, ok }}
				}}
				args.TxProcessor = &testscommon.TxProcessorMock{ProcessTransactionCalled: func(*transaction.Transaction) (vmcommon.ReturnCode, error) {
					calls++
					return vmcommon.Ok, nil
				}}
				receiver, err = NewTransactionPreprocessor(args)
			case "reward":
				args := createDefaultRewardsProcessorArgs(initDataPool())
				args.Accounts = store
				args.DataPool = &testscommon.ShardedDataStub{ShardDataStoreCalled: func(string) storage.Cacher {
					return &cache.CacherStub{PeekCalled: func([]byte) (interface{}, bool) { return &rewardTx.RewardTx{Value: big.NewInt(0)}, true }}
				}}
				args.RewardProcessor = &testscommon.RewardTxProcessorMock{ProcessRewardTransactionCalled: func(*rewardTx.RewardTx) error {
					calls++
					return nil
				}}
				receiver, err = NewRewardTxPreprocessor(args)
				require.NoError(t, err)
				mb = &block.MiniBlock{TxHashes: [][]byte{[]byte("reward")}, ReceiverShardID: 1, SenderShardID: core.MetachainShardId, Type: block.RewardsBlock}
			}
			require.NoError(t, err)
			info := &testscommon.PreProcessorExecutionInfoHandlerMock{GetNumOfCrossInterMbsAndTxsCalled: getNumOfCrossInterMbsAndTxsZero}
			_, _, revert, err := receiver.ProcessMiniBlock(mb, haveTimeTrue, haveAdditionalTimeFalse, false, false, -1, info, process.GasProcessingPolicy{})
			require.False(t, revert)
			require.Zero(t, calls, "native processing must not start on a latched store")
			require.ErrorIs(t, err, state.ErrRollbackFailed)
			require.ErrorIs(t, err, state.ErrSnapshotValueOutOfBounds)
			require.Equal(t, vm.DRWANodeLocal, vm.ClassOfDRWAError(err))
			err = receiver.ProcessBlockTransactions(nil, nil, haveTimeTrue)
			require.ErrorIs(t, err, state.ErrRollbackFailed, "validator entry also refuses a latched store")
			if txs, ok := receiver.(*transactions); ok {
				_, err = txs.CreateAndProcessMiniBlocks(haveTimeTrue, nil)
				require.ErrorIs(t, err, state.ErrRollbackFailed, "proposal entry refuses before sorting or execution")
			}
			require.EqualValues(t, 5, store.balance(t, qualSP221Marker), "the failed revert left staged state")
			committed, commitErr := store.Commit()
			require.Nil(t, committed)
			require.Same(t, store.RollbackFailure(), commitErr)
			require.NoError(t, store.RecreateTrie(holders.NewDefaultRootHashesHolder(store.root)))
			require.Zero(t, store.balance(t, qualSP221Marker))
		})
	}
}

// The incoming failure leaves the real store latched; the same preprocessor
// must refuse an outgoing transaction if a caller still asks it to build one.
func TestQualY10SP221IncomingFailureCannotReachFirstOutgoingTransaction(t *testing.T) {
	store := qualSP221NewStore(t, true)
	_, mb, entries := qualDRWASCRReceiverArgs(t)
	mb.Type = block.TxBlock
	mb.SenderShardID = 0
	for _, hash := range mb.TxHashes {
		entries[string(hash)] = &transaction.Transaction{Value: big.NewInt(0)}
	}
	primary := errors.New("incoming native operation failed")
	args := createDefaultTransactionsProcessorArgs()
	args.Accounts = store
	args.DataPool = &testscommon.ShardedDataStub{ShardDataStoreCalled: func(string) storage.Cacher {
		return &cache.CacherStub{PeekCalled: func(hash []byte) (interface{}, bool) { v, ok := entries[string(hash)]; return v, ok }}
	}}
	args.TxProcessor = &testscommon.TxProcessorMock{ProcessTransactionCalled: func(*transaction.Transaction) (vmcommon.ReturnCode, error) {
		store.credit(t, qualSP221Marker, 5)
		return vmcommon.UserError, primary
	}}
	p, err := NewTransactionPreprocessor(args)
	require.NoError(t, err)
	info := &testscommon.PreProcessorExecutionInfoHandlerMock{GetNumOfCrossInterMbsAndTxsCalled: getNumOfCrossInterMbsAndTxsZero}
	_, _, _, err = p.ProcessMiniBlock(mb, haveTimeTrue, haveAdditionalTimeFalse, false, false, -1, info, process.GasProcessingPolicy{})
	require.ErrorIs(t, err, primary)
	require.ErrorIs(t, err, state.ErrRollbackFailed)
	require.Equal(t, vm.DRWANodeLocal, vm.ClassOfDRWAError(err))

	p.balanceComputation = &testscommon.BalanceComputationStub{}
	outgoingCalls := 0
	p.txProcessor = &testscommon.TxProcessorMock{ProcessTransactionCalled: func(*transaction.Transaction) (vmcommon.ReturnCode, error) {
		outgoingCalls++
		return vmcommon.Ok, nil
	}}
	wrapped := []*txcache.WrappedTransaction{{Tx: &transaction.Transaction{
		Nonce: 0, SndAddr: qualSP221Holder, RcvAddr: qualSP221Marker,
		Value: big.NewInt(0), GasPrice: 1, GasLimit: 1000,
	}, TxHash: []byte("outgoing after incoming failure"), SenderShardID: 0, ReceiverShardID: 0}}
	always := func() bool { return true }
	neverStuck := func(uint32) bool { return false }
	neverFull := func(int, int) bool { return false }
	_, _, err = p.createAndProcessMiniBlocksFromMeV1(always, neverStuck, neverFull, wrapped)
	require.Zero(t, outgoingCalls)
	require.ErrorIs(t, err, state.ErrRollbackFailed)
	require.Equal(t, vm.DRWANodeLocal, vm.ClassOfDRWAError(err))
	committed, commitErr := store.Commit()
	require.Nil(t, committed)
	require.Same(t, store.RollbackFailure(), commitErr)
	require.NoError(t, store.RecreateTrie(holders.NewDefaultRootHashesHolder(store.root)))
	require.Zero(t, store.balance(t, qualSP221Marker))
}
