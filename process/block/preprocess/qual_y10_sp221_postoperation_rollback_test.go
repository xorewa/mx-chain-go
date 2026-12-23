package preprocess

import (
	"bytes"
	"errors"
	"math/big"
	"testing"

	"github.com/multiversx/mx-chain-core-go/core"
	"github.com/multiversx/mx-chain-core-go/data"
	"github.com/multiversx/mx-chain-core-go/data/block"
	"github.com/multiversx/mx-chain-core-go/data/rewardTx"
	"github.com/multiversx/mx-chain-core-go/data/smartContractResult"
	"github.com/multiversx/mx-chain-core-go/data/transaction"
	vmcommon "github.com/multiversx/mx-chain-vm-common-go"
	"github.com/stretchr/testify/require"

	"github.com/multiversx/mx-chain-go/common/holders"
	"github.com/multiversx/mx-chain-go/state"
	"github.com/multiversx/mx-chain-go/testscommon"
	"github.com/multiversx/mx-chain-go/vm"
)

// A native processor can latch a failed revert after the preprocessor's entry
// check. The validator must stop immediately and retain both causes.
func TestQualY10SP221BlockPreprocessorsStopAfterNativeRollbackFailure(t *testing.T) {
	for _, kind := range []string{"reward", "SCR"} {
		t.Run(kind, func(t *testing.T) {
			store := qualSP221NewStore(t, true)
			original := errors.New("native processor failed")
			calls := 0
			latch := func() {
				calls++
				store.credit(t, qualSP221Marker, 5)
				require.ErrorIs(t, store.RevertToSnapshot(0), state.ErrSnapshotValueOutOfBounds)
			}
			hashes := [][]byte{[]byte("first"), []byte("second")}
			var body *block.Body
			var header *block.Header
			var processBlock func() error
			switch kind {
			case "reward":
				args := createDefaultRewardsProcessorArgs(initDataPool())
				args.Accounts = store
				args.RewardProcessor = &testscommon.RewardTxProcessorMock{
					ProcessRewardTransactionCalled: func(*rewardTx.RewardTx) error {
						latch()
						return original
					},
				}
				p, err := NewRewardTxPreprocessor(args)
				require.NoError(t, err)
				first := &rewardTx.RewardTx{RcvAddr: qualSP221Marker, Value: big.NewInt(0)}
				second := &rewardTx.RewardTx{RcvAddr: qualSP221Marker, Value: big.NewInt(0)}
				p.AddTxs(hashes, []data.TransactionHandler{first, second})
				mb := &block.MiniBlock{TxHashes: hashes, ReceiverShardID: 1, SenderShardID: 0, Type: block.RewardsBlock}
				hash, err := core.CalculateHash(p.marshalizer, p.hasher, mb)
				require.NoError(t, err)
				body = &block.Body{MiniBlocks: []*block.MiniBlock{mb}}
				header = &block.Header{MiniBlockHeaders: []block.MiniBlockHeader{{TxCount: 2, Hash: hash}}}
				processBlock = func() error { return p.ProcessBlockTransactions(header, body, haveTimeTrue) }
			case "SCR":
				args := createDefaultSmartContractProcessorArgs(initDataPool())
				args.Accounts = store
				args.ScrProcessor = &testscommon.TxProcessorMock{
					ProcessSmartContractResultCalled: func(*smartContractResult.SmartContractResult) (vmcommon.ReturnCode, error) {
						latch()
						return vmcommon.UserError, original
					},
				}
				p, err := NewSmartContractResultPreprocessor(args)
				require.NoError(t, err)
				p.scrForBlock.AddTransaction(hashes[0], &smartContractResult.SmartContractResult{RcvAddr: qualSP221Marker}, 0, 0)
				p.scrForBlock.AddTransaction(hashes[1], &smartContractResult.SmartContractResult{RcvAddr: qualSP221Marker}, 0, 0)
				mb := &block.MiniBlock{TxHashes: hashes, ReceiverShardID: 0, SenderShardID: 1, Type: block.SmartContractResultBlock}
				hash, err := core.CalculateHash(p.marshalizer, p.hasher, mb)
				require.NoError(t, err)
				body = &block.Body{MiniBlocks: []*block.MiniBlock{mb}}
				header = &block.Header{MiniBlockHeaders: []block.MiniBlockHeader{{TxCount: 2, Hash: hash}}}
				processBlock = func() error { return p.ProcessBlockTransactions(header, body, haveTimeTrue) }
			}
			err := processBlock()
			require.Equal(t, 1, calls, "the second native effect must not run")
			require.ErrorIs(t, err, original)
			require.ErrorIs(t, err, state.ErrRollbackFailed)
			require.ErrorIs(t, err, state.ErrSnapshotValueOutOfBounds)
			require.Equal(t, vm.DRWANodeLocal, vm.ClassOfDRWAError(err))
			require.EqualValues(t, 5, store.balance(t, qualSP221Marker))
			committed, commitErr := store.Commit()
			require.Nil(t, committed)
			require.Same(t, store.RollbackFailure(), commitErr)
			require.NoError(t, store.RecreateTrie(holders.NewDefaultRootHashesHolder(store.root)))
			require.Zero(t, store.balance(t, qualSP221Marker))
		})
	}
}

func TestQualY10SP221BlockTransactionsStopAfterNativeRollbackFailure(t *testing.T) {
	store := qualSP221NewStore(t, true)
	original := errors.New("native transaction failed")
	calls := 0
	args := createDefaultTransactionsProcessorArgs()
	args.Accounts = store
	args.ShardCoordinator = createAddressShardCoordinator()
	args.TxProcessor = &testscommon.TxProcessorMock{
		ProcessTransactionCalled: func(*transaction.Transaction) (vmcommon.ReturnCode, error) {
			calls++
			store.credit(t, qualSP221Marker, 5)
			require.ErrorIs(t, store.RevertToSnapshot(0), state.ErrSnapshotValueOutOfBounds)
			return vmcommon.UserError, original
		},
	}
	p, err := NewTransactionPreprocessor(args)
	require.NoError(t, err)
	hashes := [][]byte{[]byte("first"), []byte("second")}
	for _, hash := range hashes {
		p.AddTxForCurrentBlock(hash, &transaction.Transaction{
			SndAddr: qualSP221Holder, RcvAddr: bytes.Repeat([]byte{0}, 32),
			Value: big.NewInt(0), GasPrice: 1, GasLimit: 1000,
		}, 1, 0)
	}
	mb := &block.MiniBlock{TxHashes: hashes, ReceiverShardID: 0, SenderShardID: 1, Type: block.TxBlock}
	hash, hashErr := core.CalculateHash(p.marshalizer, p.hasher, mb)
	require.NoError(t, hashErr)
	header := &block.Header{MiniBlockHeaders: []block.MiniBlockHeader{{TxCount: 2, Hash: hash}}}
	err = p.ProcessBlockTransactions(header, &block.Body{MiniBlocks: []*block.MiniBlock{mb}}, haveTimeTrue)
	require.Equal(t, 1, calls, "the second native transaction must not run")
	require.ErrorIs(t, err, original)
	require.ErrorIs(t, err, state.ErrRollbackFailed)
	require.ErrorIs(t, err, state.ErrSnapshotValueOutOfBounds)
	require.Equal(t, vm.DRWANodeLocal, vm.ClassOfDRWAError(err))
	committed, commitErr := store.Commit()
	require.Nil(t, committed)
	require.Same(t, store.RollbackFailure(), commitErr)
	require.NoError(t, store.RecreateTrie(holders.NewDefaultRootHashesHolder(store.root)))
	require.Zero(t, store.balance(t, qualSP221Marker))
}
