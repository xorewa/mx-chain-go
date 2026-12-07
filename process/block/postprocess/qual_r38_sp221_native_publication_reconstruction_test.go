package postprocess

import (
	"bytes"
	"math/big"
	"path/filepath"
	"sort"
	"testing"

	"github.com/multiversx/mx-chain-core-go/core"
	"github.com/multiversx/mx-chain-core-go/core/pubkeyConverter"
	"github.com/multiversx/mx-chain-core-go/data"
	"github.com/multiversx/mx-chain-core-go/data/block"
	"github.com/multiversx/mx-chain-core-go/data/receipt"
	"github.com/multiversx/mx-chain-core-go/data/scheduled"
	"github.com/multiversx/mx-chain-core-go/data/smartContractResult"
	"github.com/multiversx/mx-chain-core-go/data/transaction"
	"github.com/multiversx/mx-chain-core-go/hashing/blake2b"
	"github.com/multiversx/mx-chain-core-go/marshal"
	"github.com/multiversx/mx-chain-go/common"
	"github.com/multiversx/mx-chain-go/common/ordering"
	"github.com/multiversx/mx-chain-go/dataRetriever"
	"github.com/multiversx/mx-chain-go/dataRetriever/dataPool"
	"github.com/multiversx/mx-chain-go/process/transactionLog"
	"github.com/multiversx/mx-chain-go/sharding"
	"github.com/multiversx/mx-chain-go/storage/database"
	"github.com/multiversx/mx-chain-go/storage/storageunit"
	"github.com/multiversx/mx-chain-go/testscommon/economicsmocks"
	"github.com/multiversx/mx-chain-go/testscommon/enableEpochsHandlerMock"
	vmcommon "github.com/multiversx/mx-chain-vm-common-go"
	"github.com/stretchr/testify/require"
)

// Positive publication/readback fixture starts at the native output owners.
// Actual SCR workset, fee accumulator, log processor, and disk stores are
// composed for two successive ordinary rounds. It is not block execution or
// a claim of canonicality; the model consists of independent fixture outputs.
func TestQualR38SP221NativePublicationReconstruction(t *testing.T) {
	codec, hasher := &marshal.GogoProtoMarshalizer{}, blake2b.NewBlake2b()
	converter, err := pubkeyConverter.NewBech32PubkeyConverter(32, "erd")
	require.NoError(t, err)
	coord, err := sharding.NewMultiShardCoordinator(2, 0)
	require.NoError(t, err)
	sender, receiver := bytes.Repeat([]byte{0x22}, 32), bytes.Repeat([]byte{0x44}, 32)
	require.Equal(t, uint32(0), coord.ComputeId(sender))
	require.Equal(t, uint32(0), coord.ComputeId(receiver))
	root := t.TempDir()
	open := func(name string) *storageunit.Unit {
		t.Helper()
		cache, err := storageunit.NewCache(storageunit.CacheConfig{Type: "LRU", Capacity: 100})
		require.NoError(t, err)
		disk, err := database.NewLevelDB(filepath.Join(root, name), 1, 10, 4, 0)
		require.NoError(t, err)
		store, err := storageunit.NewStorageUnit(cache, disk)
		require.NoError(t, err)
		return store
	}
	chain := dataRetriever.NewChainStorer()
	chain.AddStorer(dataRetriever.UnsignedTransactionUnit, open("results"))
	logStore := open("logs")
	logs, err := transactionLog.NewTxLogProcessor(transactionLog.ArgTxLogProcessor{Storer: logStore, Marshalizer: codec, SaveInStorageEnabled: true})
	require.NoError(t, err)
	order := ordering.NewOrderedCollection()
	results, err := NewIntermediateResultsProcessor(ArgsNewIntermediateResultsProcessor{
		Hasher: hasher, Marshalizer: codec, Coordinator: coord, PubkeyConv: converter,
		Store: chain, BlockType: block.SmartContractResultBlock, CurrTxs: dataPool.NewCurrentBlockTransactionsPool(),
		EconomicsFee: &economicsmocks.EconomicsHandlerMock{}, EnableEpochsHandler: enableEpochsHandlerMock.NewEnableEpochsHandlerStub(common.KeepExecOrderOnCreatedSCRsFlag),
		TxExecutionOrderHandler: order,
	})
	require.NoError(t, err)
	accumulator := NewFeeAccumulator()
	receipts, err := NewOneMiniBlockPostProcessor(hasher, codec, coord, chain, block.ReceiptBlock, dataRetriever.UnsignedTransactionUnit, &economicsmocks.EconomicsHandlerMock{})
	require.NoError(t, err)
	type expectedReceipt struct {
		hash, raw []byte
		item      *receipt.Receipt
	}
	var receiptHistory []expectedReceipt
	type expectedItem struct {
		hash, logKey, resultBytes []byte
		log                       *transaction.Log
	}
	var expected []expectedItem
	for round, initial := range []int64{11, 19} {
		results.CreateBlockStarted()
		receipts.CreateBlockStarted()
		require.Empty(t, receipts.GetAllCurrentFinishedTxs())
		logs.Clean()
		accumulator.CreateBlockStarted(scheduled.GasAndFees{AccumulatedFees: big.NewInt(initial), DeveloperFees: big.NewInt(2)})
		var hashes, receiptHashes [][]byte
		for index, amount := range []int64{3, 5} {
			original := &transaction.Transaction{Nonce: uint64(round*10 + index), SndAddr: sender, RcvAddr: receiver, Value: big.NewInt(amount), GasPrice: 2, GasLimit: 10}
			logKey, err := core.CalculateHash(codec, hasher, original)
			require.NoError(t, err)
			result := &smartContractResult.SmartContractResult{Nonce: original.Nonce, Value: big.NewInt(amount), SndAddr: sender, RcvAddr: receiver, OriginalTxHash: logKey, PrevTxHash: logKey, GasLimit: 2, GasPrice: 2}
			hash, err := core.CalculateHash(codec, hasher, result)
			require.NoError(t, err)
			encoded, err := codec.Marshal(result)
			require.NoError(t, err)
			results.InitProcessedResults(logKey, nil)
			require.NoError(t, results.AddIntermediateTransactions([]data.TransactionHandler{result}, logKey))
			accumulator.ProcessTransactionFee(big.NewInt(amount*2), big.NewInt(1), logKey)
			refund := &receipt.Receipt{SndAddr: sender, Value: big.NewInt(amount + 1), TxHash: logKey, Data: []byte("ordinary fee refund")}
			raw, err := codec.Marshal(refund)
			require.NoError(t, err)
			receiptHash := hasher.Compute(string(raw))
			receipts.InitProcessedResults(logKey, nil)
			require.NoError(t, receipts.AddIntermediateTransactions([]data.TransactionHandler{refund}, logKey))
			receiptHistory = append(receiptHistory, expectedReceipt{receiptHash, raw, refund})
			receiptHashes = append(receiptHashes, receiptHash)
			label := []byte{byte('a' + round*2 + index)}
			entry := &vmcommon.LogEntry{Identifier: []byte("ordinary-display"), Address: receiver, Topics: [][]byte{label}, Data: [][]byte{[]byte("completed"), label}}
			require.NoError(t, logs.SaveLog(logKey, original, []*vmcommon.LogEntry{entry}))
			want := &transaction.Log{Address: receiver, Events: []*transaction.Event{{Identifier: []byte("ordinary-display"), Address: receiver, Topics: [][]byte{label}, Data: []byte("completed"), AdditionalData: [][]byte{[]byte("completed"), label}}}}
			expected = append(expected, expectedItem{hash: hash, logKey: logKey, resultBytes: encoded, log: want})
			hashes = append(hashes, hash)
		}
		require.Equal(t, big.NewInt(initial+16), accumulator.GetAccumulatedFees())
		require.Equal(t, big.NewInt(4), accumulator.GetDeveloperFees())
		mb := results.CreateAllInterMiniBlocks()
		require.Len(t, mb, 1)
		require.Equal(t, hashes, mb[0].TxHashes)
		require.NoError(t, results.VerifyInterMiniBlocks(&block.Body{MiniBlocks: mb}))
		results.SaveCurrentIntermediateTxToStorage()
		sort.Slice(receiptHashes, func(i, j int) bool { return bytes.Compare(receiptHashes[i], receiptHashes[j]) < 0 })
		wantReceiptMinis := []*block.MiniBlock{{Type: block.ReceiptBlock, SenderShardID: 0, ReceiverShardID: 0, TxHashes: receiptHashes}}
		require.Equal(t, wantReceiptMinis, receipts.CreateAllInterMiniBlocks())
		require.NoError(t, receipts.VerifyInterMiniBlocks(&block.Body{MiniBlocks: wantReceiptMinis}))
		receipts.SaveCurrentIntermediateTxToStorage()
		current := logs.GetAllCurrentLogs()
		require.Len(t, current, 2)
		for i, entry := range current {
			want := expected[round*2+i]
			require.Equal(t, string(want.logKey), entry.GetTxHash())
			require.Equal(t, want.log, entry.GetLogHandler())
		}
	}
	logs.Clean()
	require.Empty(t, logs.GetAllCurrentLogs())
	require.NoError(t, chain.CloseAll())
	require.NoError(t, logStore.Close())
	chain = dataRetriever.NewChainStorer()
	chain.AddStorer(dataRetriever.UnsignedTransactionUnit, open("results"))
	defer func() { require.NoError(t, chain.CloseAll()) }()
	logStore = open("logs")
	defer func() { require.NoError(t, logStore.Close()) }()
	logs, err = transactionLog.NewTxLogProcessor(transactionLog.ArgTxLogProcessor{Storer: logStore, Marshalizer: codec, SaveInStorageEnabled: true})
	require.NoError(t, err)
	require.Empty(t, logs.GetAllCurrentLogs())
	for _, want := range receiptHistory {
		raw, err := chain.Get(dataRetriever.UnsignedTransactionUnit, want.hash)
		require.NoError(t, err)
		require.Equal(t, want.raw, raw)
		got := &receipt.Receipt{}
		require.NoError(t, codec.Unmarshal(got, raw))
		require.Equal(t, want.item, got)
	}
	for _, want := range expected {
		raw, err := chain.Get(dataRetriever.UnsignedTransactionUnit, want.hash)
		require.NoError(t, err)
		require.Equal(t, want.resultBytes, raw)
		actual, err := logs.GetLog(want.logKey)
		require.NoError(t, err)
		require.Equal(t, want.log, actual)
	}
}
