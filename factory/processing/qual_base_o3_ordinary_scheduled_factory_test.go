package processing_test

import (
	"bytes"
	"encoding/json"
	"math/big"
	"testing"
	"time"

	"github.com/multiversx/mx-chain-core-go/core"
	"github.com/multiversx/mx-chain-core-go/data/block"
	"github.com/multiversx/mx-chain-core-go/data/transaction"
	"github.com/multiversx/mx-chain-go/common"
	"github.com/multiversx/mx-chain-go/common/ordering"
	"github.com/multiversx/mx-chain-go/dataRetriever"
	"github.com/multiversx/mx-chain-go/factory/disabled"
	"github.com/multiversx/mx-chain-go/factory/mock"
	processComp "github.com/multiversx/mx-chain-go/factory/processing"
	"github.com/multiversx/mx-chain-go/process"
	"github.com/multiversx/mx-chain-go/process/block/preprocess"
	"github.com/multiversx/mx-chain-go/state"
	"github.com/multiversx/mx-chain-go/testscommon/components"
	"github.com/stretchr/testify/require"
)

// Portable ordinary factory control. No regulated transaction, native
// validation supplier or admission fixture is constructed.
func TestQualBaseO3OrdinaryScheduledFactory(t *testing.T) {
	shards := mock.NewMultiShardsCoordinatorMock(2)
	args := components.GetProcessComponentsFactoryArgs(shards)
	order := ordering.NewOrderedCollection()
	args.TxExecutionOrderHandler = order
	factory, err := processComp.NewProcessComponentsFactory(args)
	require.NoError(t, err)
	managed, err := processComp.NewManagedProcessComponents(factory)
	require.NoError(t, err)
	require.NoError(t, managed.Create())
	t.Cleanup(func() { _ = managed.Close() })
	receipt := qualBaseO3OrdinaryScheduledObservation(t, args, shards, args.State.AccountsAdapter(), managed.ScheduledTxsExecutionHandler(), managed.BlockProcessor(), order)
	t.Logf("O3_FACTORY_WIRE %s", receipt)
}

func qualBaseO3OrdinaryScheduledObservation(t *testing.T, args processComp.ProcessComponentsFactoryArgs, shards *mock.MultipleShardsCoordinatorMock, store state.AccountsAdapter, scheduler process.ScheduledTxsExecutionHandler, bp process.BlockProcessor, order common.TxExecutionOrderHandler) []byte {
	t.Helper()
	require.NotNil(t, scheduler)
	require.NotNil(t, bp)

	sender, receiver := bytes.Repeat([]byte{0x22}, 32), bytes.Repeat([]byte{0x44}, 32)
	require.Equal(t, shards.SelfId(), shards.ComputeId(sender))
	require.Equal(t, shards.SelfId(), shards.ComputeId(receiver))
	account, err := store.LoadAccount(sender)
	require.NoError(t, err)
	funds := new(big.Int).Exp(big.NewInt(10), big.NewInt(23), nil)
	require.NoError(t, account.(state.UserAccountHandler).AddToBalance(funds))
	require.NoError(t, store.SaveAccount(account))
	before, err := store.Commit()
	require.NoError(t, err)
	require.Zero(t, store.JournalLen())
	order.Clear()
	scheduler.Init()
	require.ErrorIs(t, scheduler.Execute([]byte("missing ordinary transaction")), process.ErrMissingTransaction)
	current, err := store.RootHash()
	require.NoError(t, err)
	require.Equal(t, before, current)
	require.Zero(t, store.JournalLen())

	var hashes [][]byte
	for i := uint64(0); i < 2; i++ {
		tx := &transaction.Transaction{Nonce: i, Value: big.NewInt(7), SndAddr: sender, RcvAddr: receiver,
			GasPrice: args.CoreData.EconomicsData().MinGasPrice(), GasLimit: args.CoreData.EconomicsData().MinGasLimit(), Version: 1}
		hash, hashErr := core.CalculateHash(args.CoreData.InternalMarshalizer(), args.CoreData.Hasher(), tx)
		require.NoError(t, hashErr)
		require.True(t, scheduler.AddScheduledTx(hash, tx))
		require.False(t, scheduler.AddScheduledTx(hash, tx))
		hashes = append(hashes, hash)
	}
	require.ErrorIs(t, scheduler.ExecuteAll(func() time.Duration { return 0 }), process.ErrTimeIsOut)
	current, err = store.RootHash()
	require.NoError(t, err)
	require.Equal(t, before, current)
	require.Zero(t, store.JournalLen())
	require.Empty(t, order.GetItems())
	mb := &block.MiniBlock{Type: block.TxBlock, SenderShardID: shards.SelfId(), ReceiverShardID: shards.SelfId(), TxHashes: hashes}
	mbh := block.MiniBlockHeader{Type: block.TxBlock, SenderShardID: shards.SelfId(), ReceiverShardID: shards.SelfId(), TxCount: 2}
	require.NoError(t, mbh.SetProcessingType(int32(block.Scheduled)))
	header := &block.HeaderV2{Header: &block.Header{ShardID: shards.SelfId(), MiniBlockHeaders: []block.MiniBlockHeader{mbh}}}
	require.NoError(t, bp.ProcessScheduledBlock(header, &block.Body{MiniBlocks: block.MiniBlockSlice{mb}}, func() time.Duration { return time.Second }))
	after, err := store.RootHash()
	require.NoError(t, err)
	require.NotEqual(t, before, after)
	require.Equal(t, after, scheduler.GetScheduledRootHash())
	require.Equal(t, hashes, order.GetItems())
	require.Equal(t, block.MiniBlockSlice{mb}, scheduler.GetScheduledMiniBlocks())
	gotSender, err := store.GetExistingAccount(sender)
	require.NoError(t, err)
	require.EqualValues(t, 2, gotSender.GetNonce())
	gotReceiver, err := store.GetExistingAccount(receiver)
	require.NoError(t, err)
	require.Equal(t, big.NewInt(14), gotReceiver.(state.UserAccountHandler).GetBalance())
	fees := scheduler.GetScheduledGasAndFees()
	require.Positive(t, fees.AccumulatedFees.Sign())
	journal := store.JournalLen()
	require.Positive(t, journal)
	key := []byte("ordinary scheduled factory result")
	scheduler.SaveStateIfNeeded(key)
	storer, err := args.Data.StorageService().GetStorer(dataRetriever.ScheduledSCRsUnit)
	require.NoError(t, err)
	raw, err := storer.Get(key)
	require.NoError(t, err)
	require.NotEmpty(t, raw)
	scheduler.SetScheduledRootHash([]byte("other ordinary root"))
	require.NoError(t, scheduler.RollBackToBlock(key))
	require.Equal(t, after, scheduler.GetScheduledRootHash())
	require.Equal(t, fees, scheduler.GetScheduledGasAndFees())
	require.Equal(t, block.MiniBlockSlice{mb}, scheduler.GetScheduledMiniBlocks())
	// Reconstruct a fresh read owner over the exact factory persistence unit.
	fresh, err := preprocess.NewScheduledTxsExecution(&disabled.TxProcessor{}, &disabled.TxCoordinator{}, storer,
		args.CoreData.InternalMarshalizer(), args.CoreData.Hasher(), shards, ordering.NewOrderedCollection())
	require.NoError(t, err)
	require.NoError(t, fresh.RollBackToBlock(key))
	require.Equal(t, after, fresh.GetScheduledRootHash())
	require.Equal(t, fees, fresh.GetScheduledGasAndFees())
	require.Equal(t, scheduler.GetScheduledMiniBlocks(), fresh.GetScheduledMiniBlocks())
	require.Equal(t, scheduler.GetScheduledIntermediateTxs(), fresh.GetScheduledIntermediateTxs())
	observed, err := store.RootHash()
	require.NoError(t, err)
	require.Equal(t, after, observed)
	require.Equal(t, journal, store.JournalLen())
	receipt, err := json.Marshal(struct {
		Before, After, Wire []byte
		Journal             int
		Order               [][]byte
		Fees                interface{}
		Sender, Receiver    string
	}{
		before, after, raw, journal, order.GetItems(), fees, gotSender.(state.UserAccountHandler).GetBalance().String(), gotReceiver.(state.UserAccountHandler).GetBalance().String(),
	})
	require.NoError(t, err)
	return receipt
}
