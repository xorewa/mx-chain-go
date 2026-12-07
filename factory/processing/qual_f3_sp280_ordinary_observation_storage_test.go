package processing

import (
	"bytes"
	"math/big"
	"testing"

	"github.com/multiversx/mx-chain-core-go/core"
	"github.com/multiversx/mx-chain-core-go/data"
	"github.com/multiversx/mx-chain-core-go/data/batch"
	"github.com/multiversx/mx-chain-core-go/data/block"
	"github.com/multiversx/mx-chain-core-go/data/receipt"
	"github.com/multiversx/mx-chain-core-go/data/smartContractResult"
	"github.com/multiversx/mx-chain-core-go/hashing/blake2b"
	"github.com/multiversx/mx-chain-core-go/marshal"
	"github.com/multiversx/mx-chain-go/common"
	"github.com/multiversx/mx-chain-go/common/holders"
	"github.com/multiversx/mx-chain-go/dataRetriever"
	"github.com/multiversx/mx-chain-go/dataRetriever/dataPool"
	"github.com/multiversx/mx-chain-go/process/block/postprocess"
	"github.com/multiversx/mx-chain-go/process/drwa"
	"github.com/multiversx/mx-chain-go/process/receipts"
	"github.com/multiversx/mx-chain-go/sharding"
	"github.com/multiversx/mx-chain-go/testscommon"
	executionOrder "github.com/multiversx/mx-chain-go/testscommon/common"
	"github.com/multiversx/mx-chain-go/testscommon/economicsmocks"
	"github.com/multiversx/mx-chain-go/testscommon/enableEpochsHandlerMock"
	storageMock "github.com/multiversx/mx-chain-go/testscommon/storage"
	"github.com/multiversx/mx-chain-go/trie"
	"github.com/stretchr/testify/require"
)

// Native ordinary postprocessor, V3 receipt-holder repository and positive raw
// observation read after cold epoch storage reopen. These are ordinary
// metadata fixtures; no transaction submission, result proof, execution
// authority, economic refund, settlement or source-completion is asserted.
func TestQualF3SP280OrdinaryObservationStorageColdRead(t *testing.T) {
	const epoch, shard = uint32(7), uint32(1)
	mar, hash := &marshal.GogoProtoMarshalizer{}, blake2b.NewBlake2b()
	coord, err := sharding.NewMultiShardCoordinator(2, shard)
	require.NoError(t, err)

	dir := t.TempDir()
	open := func() *dataRetriever.ChainStorer {
		t.Helper()
		store := dataRetriever.NewChainStorer()
		for _, unit := range []dataRetriever.UnitType{dataRetriever.MiniBlockUnit, dataRetriever.UnsignedTransactionUnit, dataRetriever.ReceiptsUnit} {
			s, _ := qualEvidenceNativeStorer(t, dir, unit, epoch)
			store.AddStorer(unit, s)
		}
		return store
	}
	store := open()
	t.Cleanup(func() {
		if store != nil {
			require.NoError(t, store.CloseAll())
		}
	})
	encode := func(v interface{}) []byte {
		t.Helper()
		raw, err := mar.Marshal(v)
		require.NoError(t, err)
		return raw
	}

	flags := enableEpochsHandlerMock.NewEnableEpochsHandlerStub(common.KeepExecOrderOnCreatedSCRsFlag)
	fees := &economicsmocks.EconomicsHandlerMock{}
	processor, err := postprocess.NewIntermediateResultsProcessor(postprocess.ArgsNewIntermediateResultsProcessor{
		Hasher: hash, Marshalizer: mar, Coordinator: coord,
		PubkeyConv: testscommon.NewPubkeyConverterMock(32), Store: store,
		BlockType: block.SmartContractResultBlock, CurrTxs: dataPool.NewCurrentBlockTransactionsPool(),
		EconomicsFee: fees, EnableEpochsHandler: flags, TxExecutionOrderHandler: &executionOrder.TxExecutionOrderHandlerStub{},
	})
	require.NoError(t, err)
	receiptProcessor, err := postprocess.NewOneMiniBlockPostProcessor(hash, mar, coord, store,
		block.ReceiptBlock, dataRetriever.UnsignedTransactionUnit, fees)
	require.NoError(t, err)

	sender, receiver := bytes.Repeat([]byte{0x35}, 32), bytes.Repeat([]byte{0x37}, 32)
	require.Equal(t, shard, coord.ComputeId(sender))
	require.Equal(t, shard, coord.ComputeId(receiver))
	original, previous := hash.Compute("ordinary originating record"), hash.Compute("ordinary preceding record")
	scr := &smartContractResult.SmartContractResult{Nonce: 5, Value: big.NewInt(7), SndAddr: sender,
		RcvAddr: receiver, PrevTxHash: previous, OriginalTxHash: original, Data: []byte("ordinary-result-data")}
	require.NoError(t, scr.CheckIntegrity())
	scrRaw := encode(scr)
	scrHash := hash.Compute(string(scrRaw))
	require.NoError(t, processor.AddIntermediateTransactions([]data.TransactionHandler{scr}, previous))
	scrMinis := processor.CreateAllInterMiniBlocks()
	require.Len(t, scrMinis, 1)
	require.Equal(t, &block.MiniBlock{Type: block.SmartContractResultBlock, SenderShardID: shard,
		ReceiverShardID: shard, TxHashes: [][]byte{scrHash}}, scrMinis[0])
	processor.SaveCurrentIntermediateTxToStorage()

	// The ordinary receipt writer keeps its payload in UnsignedTransactionUnit;
	// it is not the DRWA lifecycle journal's different receipt namespace.
	ordinaryReceipt := &receipt.Receipt{Value: big.NewInt(3), SndAddr: sender, TxHash: original, Data: []byte("ordinary fee record")}
	receiptRaw := encode(ordinaryReceipt)
	receiptKey := hash.Compute(string(receiptRaw))
	require.NoError(t, receiptProcessor.AddIntermediateTransactions([]data.TransactionHandler{ordinaryReceipt}, original))
	receiptMinis := receiptProcessor.CreateAllInterMiniBlocks()
	require.Len(t, receiptMinis, 1)
	require.Equal(t, &block.MiniBlock{Type: block.ReceiptBlock, SenderShardID: shard,
		ReceiverShardID: shard, TxHashes: [][]byte{receiptKey}}, receiptMinis[0])
	receiptProcessor.SaveCurrentIntermediateTxToStorage()

	// Observe the ordinary SCR miniblock's actual native bytes. The native
	// block storage operation is Put(MiniBlockUnit, native hash, native bytes).
	scrMiniRaw := encode(scrMinis[0])
	scrMiniHash := hash.Compute(string(scrMiniRaw))
	require.NoError(t, store.Put(dataRetriever.MiniBlockUnit, scrMiniHash, scrMiniRaw))
	receiptMiniHash := hash.Compute(string(encode(receiptMinis[0])))

	repo, err := receipts.NewReceiptsRepository(receipts.ArgsNewReceiptsRepository{Marshaller: mar, Hasher: hash, Store: store})
	require.NoError(t, err)
	saveHolder := func(minis []*block.MiniBlock, keys [][]byte, headerHash []byte, nonce uint64) []byte {
		t.Helper()
		holderHash, err := core.CalculateHash(mar, hash, &batch.Batch{Data: keys})
		require.NoError(t, err)
		result := &block.ExecutionResult{BaseExecutionResult: &block.BaseExecutionResult{
			HeaderHash: headerHash, HeaderNonce: nonce, HeaderEpoch: epoch}, ReceiptsHash: holderHash}
		require.NoError(t, repo.SaveReceiptsForExecResult(holders.NewReceiptsHolder(minis), result))
		return holderHash
	}
	scrHolderHash := saveHolder(scrMinis, [][]byte{scrMiniHash}, hash.Compute("ordinary SCR result"), 1)
	ordinaryReceiptOrigin := hash.Compute("ordinary receipt result")
	ordinaryReceiptHolderHash := saveHolder(receiptMinis, [][]byte{receiptMiniHash}, ordinaryReceiptOrigin, 2)

	require.NoError(t, store.CloseAll())
	store = nil
	store = open()

	cacheArgs := storageMock.GetStorageManagerArgs()
	cacheArgs.MainStorer, cacheArgs.Marshalizer, cacheArgs.Hasher = testscommon.CreateMemUnit(), mar, hash
	cache, err := trie.NewTrieStorageManager(cacheArgs)
	require.NoError(t, err)
	t.Cleanup(func() { require.NoError(t, cache.Close()) })
	reader, err := drwa.NewResultAccountReader(drwa.ArgsResultAccountReader{StorageManager: cache,
		Marshaller: mar, Hasher: hash, EnableEpochsHandler: flags, MaxTrieLevelInMemory: 5})
	require.NoError(t, err)
	limit := len(scrMiniHash) + len(scrHash) + len(scrMiniRaw) + len(scrRaw)
	readSCR := func() ([]byte, []byte) {
		t.Helper()
		mb, payload, err := reader.ReadNativeSCRPayloads(store, epoch, scrMiniHash, scrHash, limit)
		require.NoError(t, err)
		require.Equal(t, scrMiniRaw, mb)
		require.Equal(t, scrRaw, payload)
		return mb, payload
	}
	mb, payload := readSCR()
	// The observation is detached ordinary metadata, not a modified store.
	mb[0] ^= 1
	payload[0] ^= 1
	readSCR()

	// An ordinary SCR-only receipt holder has native miniblocks but no
	// lifecycle receipt payload. This is storage DATA, never a typed outcome.
	ordinaryEvidence, err := drwa.LoadNativeLifecycleReceiptEvidence(store, mar, hash, epoch, scrHolderHash, 4096)
	require.NoError(t, err)
	require.Equal(t, [][]byte{scrMiniRaw}, ordinaryEvidence.Miniblocks)
	require.Empty(t, ordinaryEvidence.ReceiptPayloads)

	// The separate ordinary receipt remains readable through the original
	// native receipt repository and native unsigned-transaction storage.
	repo, err = receipts.NewReceiptsRepository(receipts.ArgsNewReceiptsRepository{Marshaller: mar, Hasher: hash, Store: store})
	require.NoError(t, err)
	header := &block.Header{Epoch: epoch, Nonce: 2, ReceiptsHash: ordinaryReceiptHolderHash}
	readHolder, err := repo.LoadReceipts(ordinaryReceiptHolderHash, header, ordinaryReceiptOrigin)
	require.NoError(t, err)
	require.Equal(t, receiptMinis, readHolder.GetMiniblocks())
	storer, err := store.GetStorer(dataRetriever.UnsignedTransactionUnit)
	require.NoError(t, err)
	restored, err := storer.GetFromEpoch(receiptKey, epoch)
	require.NoError(t, err)
	require.Equal(t, receiptRaw, restored)
}
