package processing_test

import (
	"bytes"
	"math/big"
	"testing"

	"github.com/multiversx/mx-chain-core-go/data"
	"github.com/multiversx/mx-chain-core-go/data/block"
	"github.com/multiversx/mx-chain-core-go/data/scheduled"
	"github.com/multiversx/mx-chain-core-go/data/smartContractResult"
	"github.com/multiversx/mx-chain-go/dataRetriever"
	"github.com/multiversx/mx-chain-go/factory/mock"
	processComp "github.com/multiversx/mx-chain-go/factory/processing"
	"github.com/multiversx/mx-chain-go/process"
	"github.com/multiversx/mx-chain-go/testscommon/components"
	"github.com/stretchr/testify/require"
)

// Ordinary local component lifecycle only. The installed scheduled-result
// owner serializes and restores its own result/fee records, using inert local
// result fixtures rather than authenticated block or candidate inputs.
func TestQualBaseSP221OrdinaryInstalledScheduledReadback(t *testing.T) {
	args := components.GetProcessComponentsFactoryArgs(mock.NewMultiShardsCoordinatorMock(2))
	t.Cleanup(func() {
		for _, value := range []interface{}{args.BootstrapComponents, args.StatusComponents, args.StatusCoreComponents, args.State, args.Data, args.Network, args.Crypto, args.CoreData} {
			if closer, ok := value.(interface{ Close() error }); ok {
				require.NoError(t, closer.Close())
			}
		}
	})
	factory, err := processComp.NewProcessComponentsFactory(args)
	require.NoError(t, err)
	managed, err := processComp.NewManagedProcessComponents(factory)
	require.NoError(t, err)
	require.Nil(t, managed.ScheduledTxsExecutionHandler())
	require.NoError(t, managed.Create())
	t.Cleanup(func() { require.NoError(t, managed.Close()) })
	owner := managed.ScheduledTxsExecutionHandler()
	require.NotNil(t, owner)
	require.Same(t, owner, managed.ScheduledTxsExecutionHandler())
	require.NotNil(t, managed.BlockProcessor())
	require.NotNil(t, managed.ExecutionManager())

	storer, err := args.Data.StorageService().GetStorer(dataRetriever.ScheduledSCRsUnit)
	require.NoError(t, err)
	account := args.State.AccountsAdapter()
	root, err := account.RootHash()
	require.NoError(t, err)
	root = bytes.Clone(root)
	journal := account.JournalLen()
	unchanged := func() {
		t.Helper()
		after, err := account.RootHash()
		require.NoError(t, err)
		require.Equal(t, root, after)
		require.Equal(t, journal, account.JournalLen())
	}
	codec := args.CoreData.InternalMarshalizer()
	makeRecord := func(n int64) (*process.ScheduledInfo, []byte) {
		t.Helper()
		scr := &smartContractResult.SmartContractResult{Nonce: uint64(n), Value: big.NewInt(n), SndAddr: bytes.Repeat([]byte{1}, 32), RcvAddr: bytes.Repeat([]byte{2}, 32)}
		fees := scheduled.GasAndFees{AccumulatedFees: big.NewInt(n * 7), DeveloperFees: big.NewInt(n), GasProvided: uint64(n * 100), GasPenalized: uint64(n * 2), GasRefunded: uint64(n * 3)}
		mini := &block.MiniBlock{Type: block.SmartContractResultBlock, SenderShardID: 0, ReceiverShardID: 0, TxHashes: [][]byte{args.CoreData.Hasher().Compute(string(rune(n)))}}
		info := &process.ScheduledInfo{RootHash: root, IntermediateTxs: map[block.Type][]data.TransactionHandler{block.SmartContractResultBlock: {scr}}, GasAndFees: fees, MiniBlocks: block.MiniBlockSlice{mini}}
		want, err := codec.Marshal(&scheduled.ScheduledSCRs{RootHash: root, Scrs: []*smartContractResult.SmartContractResult{scr}, GasAndFees: &fees, ScheduledMiniBlocks: info.MiniBlocks})
		require.NoError(t, err)
		return info, want
	}
	first, firstBytes := makeRecord(11)
	second, secondBytes := makeRecord(19)
	firstKey := args.CoreData.Hasher().Compute("ordinary local scheduled result one")
	secondKey := args.CoreData.Hasher().Compute("ordinary local scheduled result two")
	owner.SaveState(firstKey, first)
	owner.SaveState(secondKey, second)
	storer.ClearCache()
	for _, record := range []struct{ key, expected []byte }{{firstKey, firstBytes}, {secondKey, secondBytes}} {
		raw, err := storer.Get(record.key)
		require.NoError(t, err)
		require.Equal(t, record.expected, raw)
	}
	check := func(info *process.ScheduledInfo) {
		t.Helper()
		require.Equal(t, info.RootHash, owner.GetScheduledRootHash())
		require.Equal(t, info.GasAndFees, owner.GetScheduledGasAndFees())
		require.Equal(t, info.IntermediateTxs, owner.GetScheduledIntermediateTxs())
		require.Equal(t, info.MiniBlocks, owner.GetScheduledMiniBlocks())
		unchanged()
	}
	require.NoError(t, owner.RollBackToBlock(secondKey))
	check(second)
	missing := args.CoreData.Hasher().Compute("ordinary local missing scheduled result")
	_, missingErr := storer.Get(missing)
	require.Error(t, missingErr)
	require.EqualError(t, owner.RollBackToBlock(missing), missingErr.Error())
	check(second)
	require.NoError(t, owner.RollBackToBlock(firstKey))
	check(first)
	require.NoError(t, owner.RollBackToBlock(secondKey))
	check(second)
	require.Same(t, owner, managed.ScheduledTxsExecutionHandler())
	require.NoError(t, managed.Close())
	require.Nil(t, managed.ScheduledTxsExecutionHandler())
	require.Nil(t, managed.BlockProcessor())
	require.Nil(t, managed.ExecutionManager())
}
