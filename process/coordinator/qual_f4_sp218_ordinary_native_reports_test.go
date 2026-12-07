package coordinator

import (
	"bytes"
	"crypto/sha256"
	"math/big"
	"sort"
	"testing"

	"github.com/multiversx/mx-chain-core-go/core"
	"github.com/multiversx/mx-chain-core-go/core/pubkeyConverter"
	"github.com/multiversx/mx-chain-core-go/data"
	"github.com/multiversx/mx-chain-core-go/data/batch"
	"github.com/multiversx/mx-chain-core-go/data/block"
	"github.com/multiversx/mx-chain-core-go/data/receipt"
	"github.com/multiversx/mx-chain-core-go/data/smartContractResult"
	"github.com/multiversx/mx-chain-core-go/data/transaction"
	sha256Impl "github.com/multiversx/mx-chain-core-go/hashing/sha256"
	"github.com/multiversx/mx-chain-core-go/marshal"
	"github.com/multiversx/mx-chain-go/common"
	"github.com/multiversx/mx-chain-go/common/ordering"
	"github.com/multiversx/mx-chain-go/dataRetriever"
	"github.com/multiversx/mx-chain-go/dataRetriever/dataPool"
	"github.com/multiversx/mx-chain-go/process"
	"github.com/multiversx/mx-chain-go/process/block/postprocess"
	"github.com/multiversx/mx-chain-go/process/factory/containers"
	"github.com/multiversx/mx-chain-go/process/mock"
	"github.com/multiversx/mx-chain-go/process/transactionLog"
	"github.com/multiversx/mx-chain-go/testscommon/economicsmocks"
	"github.com/multiversx/mx-chain-go/testscommon/enableEpochsHandlerMock"
	vmcommon "github.com/multiversx/mx-chain-vm-common-go"
	"github.com/stretchr/testify/require"
)

// The coordinator consumes the real native local result/receipt/log owners.
// Only preconstructed ordinary data is used. There is no execution, transaction
// selection, block verification, network broadcast or consensus acceptance.
func TestQualF4SP218OrdinaryNativeCoordinatorReports(t *testing.T) {
	codec, hasher := &marshal.GogoProtoMarshalizer{}, sha256Impl.NewSha256()
	shards := mock.NewMultiShardsCoordinatorMock(2)
	shards.ComputeIdCalled = func(address []byte) uint32 { return uint32(address[31]) }
	converter, err := pubkeyConverter.NewBech32PubkeyConverter(32, "erd")
	require.NoError(t, err)
	store := dataRetriever.NewChainStorer()
	fees := &economicsmocks.EconomicsHandlerMock{}
	scrOwner, err := postprocess.NewIntermediateResultsProcessor(postprocess.ArgsNewIntermediateResultsProcessor{
		Hasher: hasher, Marshalizer: codec, Coordinator: shards, PubkeyConv: converter,
		Store: store, BlockType: block.SmartContractResultBlock, CurrTxs: dataPool.NewCurrentBlockTransactionsPool(),
		EconomicsFee: fees, EnableEpochsHandler: enableEpochsHandlerMock.NewEnableEpochsHandlerStub(common.KeepExecOrderOnCreatedSCRsFlag),
		TxExecutionOrderHandler: ordering.NewOrderedCollection(),
	})
	require.NoError(t, err)
	receiptOwner, err := postprocess.NewOneMiniBlockPostProcessor(hasher, codec, shards, store, block.ReceiptBlock, dataRetriever.UnsignedTransactionUnit, fees)
	require.NoError(t, err)
	logOwner, err := transactionLog.NewTxLogProcessor(transactionLog.ArgTxLogProcessor{Marshalizer: codec})
	require.NoError(t, err)
	preprocs, err := newPreProcData(containers.NewPreProcessorsContainer())
	require.NoError(t, err)
	tc := &transactionCoordinator{
		marshalizer: codec, hasher: hasher, shardCoordinator: shards, preProcExecution: preprocs,
		keysInterimProcs: []block.Type{block.SmartContractResultBlock, block.ReceiptBlock},
		interimProcessors: map[block.Type]process.IntermediateTransactionHandler{
			block.SmartContractResultBlock: scrOwner, block.ReceiptBlock: receiptOwner,
		},
		transactionsLogProcessor: logOwner,
	}

	sender, receiver := bytes.Repeat([]byte{0x21}, 32), bytes.Repeat([]byte{0x22}, 32)
	sender[31], receiver[31] = 0, 0
	original := hasher.Compute("ordinary originating record")
	results := []*smartContractResult.SmartContractResult{
		{Nonce: 1, SndAddr: sender, RcvAddr: receiver, Value: big.NewInt(7), OriginalTxHash: original, PrevTxHash: original},
		{Nonce: 2, SndAddr: sender, RcvAddr: receiver, Value: big.NewInt(12), OriginalTxHash: original, PrevTxHash: original},
	}
	receipts := []*receipt.Receipt{
		{SndAddr: sender, Value: big.NewInt(3), TxHash: original, Data: []byte("ordinary fee return")},
		{SndAddr: sender, Value: big.NewInt(5), TxHash: original, Data: []byte("ordinary fee readback")},
	}
	scrOwner.InitProcessedResults(original, nil)
	receiptOwner.InitProcessedResults(original, nil)
	expected := make(map[block.Type]map[string]data.TransactionHandler)
	expected[block.SmartContractResultBlock], expected[block.ReceiptBlock] = make(map[string]data.TransactionHandler), make(map[string]data.TransactionHandler)
	hashes := func(items []data.TransactionHandler, typ block.Type) [][]byte {
		t.Helper()
		out := make([][]byte, 0, len(items))
		for _, item := range items {
			encoded, err := codec.Marshal(item)
			require.NoError(t, err)
			sum := sha256.Sum256(encoded)
			out = append(out, bytes.Clone(sum[:]))
			expected[typ][string(sum[:])] = item
		}
		return out
	}
	scrs := []data.TransactionHandler{results[0], results[1]}
	receiptItems := []data.TransactionHandler{receipts[0], receipts[1]}
	scrHashes := hashes(scrs, block.SmartContractResultBlock)
	receiptHashes := hashes(receiptItems, block.ReceiptBlock)
	// SCR report order is ordinary insertion order; receipt report order is lexicographic.
	sort.Slice(receiptHashes, func(i, j int) bool { return bytes.Compare(receiptHashes[i], receiptHashes[j]) < 0 })
	require.NoError(t, scrOwner.AddIntermediateTransactions(scrs, original))
	require.NoError(t, receiptOwner.AddIntermediateTransactions(receiptItems, original))
	ordinaryLog := &vmcommon.LogEntry{Identifier: []byte("ordinaryReport"), Address: receiver, Topics: [][]byte{original}, Data: [][]byte{[]byte("accepted data record")}}
	require.NoError(t, logOwner.SaveLog(scrHashes[0], results[0], []*vmcommon.LogEntry{ordinaryLog}))

	require.Equal(t, expected, tc.GetAllIntermediateTxs())
	require.Equal(t, expected[block.SmartContractResultBlock], tc.GetAllCurrentUsedTxs(block.SmartContractResultBlock))
	require.Equal(t, expected[block.ReceiptBlock], tc.GetAllCurrentUsedTxs(block.ReceiptBlock))
	detachedMap := tc.GetAllCurrentUsedTxs(block.SmartContractResultBlock)
	delete(detachedMap, string(scrHashes[0]))
	require.Equal(t, expected, tc.GetAllIntermediateTxs())

	wantSCR := &block.MiniBlock{Type: block.SmartContractResultBlock, SenderShardID: 0, ReceiverShardID: 0, TxHashes: scrHashes}
	wantReceipt := &block.MiniBlock{Type: block.ReceiptBlock, SenderShardID: 0, ReceiverShardID: 0, TxHashes: receiptHashes}
	require.Equal(t, []*block.MiniBlock{wantSCR}, scrOwner.CreateAllInterMiniBlocks())
	require.Equal(t, []*block.MiniBlock{wantReceipt}, receiptOwner.CreateAllInterMiniBlocks())
	require.Equal(t, []*block.MiniBlock{wantSCR, wantReceipt}, tc.GetCreatedInShardMiniBlocks())
	countMbs, countTxs := tc.GetNumOfCrossInterMbsAndTxs()
	require.Zero(t, countMbs)
	require.Zero(t, countTxs)
	body := &block.Body{MiniBlocks: []*block.MiniBlock{wantSCR, wantReceipt}}
	require.Equal(t, expected, tc.getAllTransactions(body))
	// Render only caller-supplied known report keys into detached bytes. No
	// destination selection, broadcast topic construction or transport.
	wireReports := make(map[string][][]byte)
	tc.appendMarshalledItems(scrOwner, scrHashes, wireReports, "ordinary-scr-report")
	tc.appendMarshalledItems(receiptOwner, receiptHashes, wireReports, "ordinary-receipt-report")
	for i, raw := range wireReports["ordinary-scr-report"] {
		item := &smartContractResult.SmartContractResult{}
		require.NoError(t, codec.Unmarshal(item, raw))
		require.Equal(t, expected[block.SmartContractResultBlock][string(scrHashes[i])], item)
		sum := sha256.Sum256(raw)
		require.Equal(t, scrHashes[i], sum[:])
	}
	require.Len(t, wireReports["ordinary-scr-report"], 2)
	for i, raw := range wireReports["ordinary-receipt-report"] {
		item := &receipt.Receipt{}
		require.NoError(t, codec.Unmarshal(item, raw))
		require.Equal(t, expected[block.ReceiptBlock][string(receiptHashes[i])], item)
		sum := sha256.Sum256(raw)
		require.Equal(t, receiptHashes[i], sum[:])
	}
	require.Len(t, wireReports["ordinary-receipt-report"], 2)
	container := &batch.Batch{}
	for _, mb := range body.MiniBlocks {
		encoded, err := codec.Marshal(mb)
		require.NoError(t, err)
		sum := sha256.Sum256(encoded)
		container.Data = append(container.Data, bytes.Clone(sum[:]))
	}
	wire, err := codec.Marshal(container)
	require.NoError(t, err)
	wantHash := sha256.Sum256(wire)
	gotHash, err := tc.CreateReceiptsHash()
	require.NoError(t, err)
	require.Equal(t, wantHash[:], gotHash)
	// Native subtotal is a report, not a canonical outcome assertion.
	freshReports := tc.GetCreatedInShardMiniBlocks()
	require.Equal(t, body.MiniBlocks, freshReports)
	logs := tc.GetAllCurrentLogs()
	require.Len(t, logs, 1)
	logData, ok := logs[0].(*transaction.LogData)
	require.True(t, ok)
	require.Equal(t, string(scrHashes[0]), logData.TxHash)
	require.Equal(t, receiver, logData.Log.Address)
	require.Len(t, logData.Log.Events, 1)
	require.Equal(t, ordinaryLog.Identifier, logData.Log.Events[0].Identifier)
	require.Equal(t, ordinaryLog.Topics, logData.Log.Events[0].Topics)
	require.Equal(t, ordinaryLog.Data, logData.Log.Events[0].AdditionalData)
	require.Equal(t, expected, tc.GetAllIntermediateTxs())
	require.Equal(t, original, results[0].OriginalTxHash)
	ordinaryHash, err := core.CalculateHash(codec, hasher, results[0])
	require.NoError(t, err)
	require.Equal(t, scrHashes[0], ordinaryHash)
}
