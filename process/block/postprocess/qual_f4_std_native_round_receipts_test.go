package postprocess

import (
	"bytes"
	"math/big"
	"testing"

	"github.com/multiversx/mx-chain-core-go/core"
	"github.com/multiversx/mx-chain-core-go/core/pubkeyConverter"
	"github.com/multiversx/mx-chain-core-go/data"
	"github.com/multiversx/mx-chain-core-go/data/block"
	"github.com/multiversx/mx-chain-core-go/data/scheduled"
	"github.com/multiversx/mx-chain-core-go/data/smartContractResult"
	"github.com/multiversx/mx-chain-core-go/hashing/blake2b"
	"github.com/multiversx/mx-chain-core-go/marshal"
	"github.com/multiversx/mx-chain-go/common"
	"github.com/multiversx/mx-chain-go/common/ordering"
	"github.com/multiversx/mx-chain-go/dataRetriever"
	"github.com/multiversx/mx-chain-go/dataRetriever/dataPool"
	"github.com/multiversx/mx-chain-go/process/mock"
	"github.com/multiversx/mx-chain-go/storage/database"
	"github.com/multiversx/mx-chain-go/storage/storageunit"
	"github.com/multiversx/mx-chain-go/testscommon/economicsmocks"
	"github.com/multiversx/mx-chain-go/testscommon/enableEpochsHandlerMock"
	"github.com/stretchr/testify/require"
)

// A valid ordinary result set is grouped, split under the ordinary gas cap,
// verified against independently assembled miniblocks and stored through the
// actual unsigned-transaction storage unit. The disk and cache are reopened
// with a fresh result processor; this is only result-store qualification.
func TestQualF4StdNativeRoundReceiptPersistence(t *testing.T) {
	codec, hasher := &marshal.GogoProtoMarshalizer{}, blake2b.NewBlake2b()
	converter, err := pubkeyConverter.NewBech32PubkeyConverter(32, "erd")
	require.NoError(t, err)
	shards := mock.NewMultiShardsCoordinatorMock(2)
	shards.ComputeIdCalled = func(address []byte) uint32 { return uint32(address[31] & 1) }
	addr := func(tag, shard byte) []byte {
		address := bytes.Repeat([]byte{tag}, 32)
		address[31] = shard
		return address
	}
	source, local, remote := addr(2, 0), addr(3, 0), addr(4, 1)
	original := hasher.Compute("ordinary completed work")
	results := []*smartContractResult.SmartContractResult{
		{Nonce: 7, Value: big.NewInt(0), SndAddr: source, RcvAddr: remote, PrevTxHash: original, OriginalTxHash: original, GasLimit: 70, GasPrice: 2, Data: []byte("ESDTTransfer@53414d504c452d616263646566@07")},
		{Nonce: 8, Value: big.NewInt(0), SndAddr: source, RcvAddr: remote, PrevTxHash: original, OriginalTxHash: original, GasLimit: 70, GasPrice: 2, Data: []byte("ESDTTransfer@53414d504c452d616263646566@03")},
		{Nonce: 9, Value: big.NewInt(40), SndAddr: source, RcvAddr: local, PrevTxHash: original, OriginalTxHash: original, GasPrice: 2},
	}
	hashes := make([][]byte, len(results))
	encoded := make([][]byte, len(results))
	toPublish := make([]data.TransactionHandler, len(results))
	for i, result := range results {
		toPublish[i] = result
		hashes[i], err = core.CalculateHash(codec, hasher, result)
		require.NoError(t, err)
		encoded[i], err = codec.Marshal(result)
		require.NoError(t, err)
	}
	expected := []*block.MiniBlock{
		{SenderShardID: 0, ReceiverShardID: 0, Type: block.SmartContractResultBlock, TxHashes: [][]byte{hashes[2]}},
		{SenderShardID: 0, ReceiverShardID: 1, Type: block.SmartContractResultBlock, TxHashes: [][]byte{hashes[0]}},
		{SenderShardID: 0, ReceiverShardID: 1, Type: block.SmartContractResultBlock, TxHashes: [][]byte{hashes[1]}},
	}

	path := t.TempDir()
	open := func() *dataRetriever.ChainStorer {
		t.Helper()
		cache, e := storageunit.NewCache(storageunit.CacheConfig{Type: "LRU", Capacity: 100})
		require.NoError(t, e)
		db, e := database.NewLevelDB(path, 1, 10, 4, 0)
		require.NoError(t, e)
		unit, e := storageunit.NewStorageUnit(cache, db)
		if e != nil {
			_ = db.Close()
		}
		require.NoError(t, e)
		chain := dataRetriever.NewChainStorer()
		chain.AddStorer(dataRetriever.UnsignedTransactionUnit, unit)
		return chain
	}
	newProcessor := func(chain *dataRetriever.ChainStorer) *intermediateResultsProcessor {
		t.Helper()
		processor, e := NewIntermediateResultsProcessor(ArgsNewIntermediateResultsProcessor{
			Hasher: hasher, Marshalizer: codec, Coordinator: shards, PubkeyConv: converter,
			Store: chain, BlockType: block.SmartContractResultBlock, CurrTxs: dataPool.NewCurrentBlockTransactionsPool(),
			EconomicsFee: &economicsmocks.EconomicsHandlerMock{
				MaxGasLimitPerMiniBlockForSafeCrossShardCalled: func() uint64 { return 100 },
			},
			EnableEpochsHandler:     enableEpochsHandlerMock.NewEnableEpochsHandlerStub(common.KeepExecOrderOnCreatedSCRsFlag),
			TxExecutionOrderHandler: ordering.NewOrderedCollection(),
		})
		require.NoError(t, e)
		return processor
	}
	checkPersisted := func(chain *dataRetriever.ChainStorer) {
		t.Helper()
		for i, hash := range hashes {
			raw, e := chain.Get(dataRetriever.UnsignedTransactionUnit, hash)
			require.NoError(t, e)
			require.Equal(t, encoded[i], raw)
			result := &smartContractResult.SmartContractResult{}
			require.NoError(t, codec.Unmarshal(result, raw))
			require.Equal(t, results[i], result)
			actualHash, e := core.CalculateHash(codec, hasher, result)
			require.NoError(t, e)
			require.Equal(t, hash, actualHash)
		}
	}

	func() {
		chain := open()
		defer func() { require.NoError(t, chain.CloseAll()) }()
		processor := newProcessor(chain)
		processor.InitProcessedResults(original, nil)
		require.NoError(t, processor.AddIntermediateTransactions(toPublish, original))
		destinations, count := processor.GetNumOfCrossInterMbsAndTxs()
		require.Equal(t, 1, destinations)
		require.Equal(t, 2, count)
		require.Equal(t, expected, processor.CreateAllInterMiniBlocks())
		require.NoError(t, processor.VerifyInterMiniBlocks(&block.Body{MiniBlocks: expected}))
		processor.SaveCurrentIntermediateTxToStorage()
		checkPersisted(chain)

		processor.CreateBlockStarted()
		require.Empty(t, processor.GetAllCurrentFinishedTxs())
		require.Nil(t, processor.GetCreatedInShardMiniBlock())
		checkPersisted(chain)
	}()

	chain := open()
	defer func() { require.NoError(t, chain.CloseAll()) }()
	fresh := newProcessor(chain)
	require.Empty(t, fresh.GetAllCurrentFinishedTxs())
	checkPersisted(chain)
}

// Ordinary fee accounting combines scheduled fees, a normal relayed original
// and native user execution, then restores the retained block amounts when an
// ordinary speculative original is removed. The next round starts from the
// exact retained totals, not from the discarded work.
func TestQualF4StdNativeFeeRoundAccounting(t *testing.T) {
	accumulator := NewFeeAccumulator()
	seed := scheduled.GasAndFees{AccumulatedFees: big.NewInt(120), DeveloperFees: big.NewInt(30)}
	accumulator.CreateBlockStarted(seed)
	original, user, retained := []byte("ordinary original"), []byte("ordinary user"), []byte("retained work")
	check := func(total, developer int64) {
		t.Helper()
		require.Equal(t, big.NewInt(total), accumulator.GetAccumulatedFees())
		require.Equal(t, big.NewInt(developer), accumulator.GetDeveloperFees())
	}
	check(120, 30)
	accumulator.ProcessTransactionFee(big.NewInt(20), big.NewInt(2), original)
	accumulator.ProcessTransactionFeeRelayedUserTx(big.NewInt(50), big.NewInt(5), user, original)
	accumulator.ProcessTransactionFee(big.NewInt(10), big.NewInt(1), user)
	accumulator.ProcessTransactionFee(big.NewInt(30), big.NewInt(3), retained)
	check(230, 41)
	accumulator.RevertFees([][]byte{original})
	check(150, 33)
	accumulator.CreateBlockStarted(scheduled.GasAndFees{
		AccumulatedFees: accumulator.GetAccumulatedFees(), DeveloperFees: accumulator.GetDeveloperFees(),
	})
	check(150, 33)
	accumulator.ProcessTransactionFee(big.NewInt(40), big.NewInt(4), []byte("next ordinary work"))
	check(190, 37)
}

// Normal speculative-block cleanup removes an original and its child
// receipts while retaining an unrelated successful ordinary result.
func TestQualF4StdNativeProvisionalReceiptRollback(t *testing.T) {
	codec, hasher := &marshal.GogoProtoMarshalizer{}, blake2b.NewBlake2b()
	converter, err := pubkeyConverter.NewBech32PubkeyConverter(32, "erd")
	require.NoError(t, err)
	cache, err := storageunit.NewCache(storageunit.CacheConfig{Type: "LRU", Capacity: 100})
	require.NoError(t, err)
	db := database.NewMemDB()
	unit, err := storageunit.NewStorageUnit(cache, db)
	if err != nil {
		_ = db.Close()
	}
	require.NoError(t, err)
	chain := dataRetriever.NewChainStorer()
	chain.AddStorer(dataRetriever.UnsignedTransactionUnit, unit)
	defer func() { require.NoError(t, chain.CloseAll()) }()
	order := ordering.NewOrderedCollection()
	resultStore, err := NewIntermediateResultsProcessor(ArgsNewIntermediateResultsProcessor{
		Hasher: hasher, Marshalizer: codec, Coordinator: mock.NewMultiShardsCoordinatorMock(2), PubkeyConv: converter,
		Store: chain, BlockType: block.SmartContractResultBlock, CurrTxs: dataPool.NewCurrentBlockTransactionsPool(),
		EconomicsFee:            &economicsmocks.EconomicsHandlerMock{},
		EnableEpochsHandler:     enableEpochsHandlerMock.NewEnableEpochsHandlerStub(common.KeepExecOrderOnCreatedSCRsFlag),
		TxExecutionOrderHandler: order,
	})
	require.NoError(t, err)
	source, beneficiary := bytes.Repeat([]byte{2}, 32), bytes.Repeat([]byte{4}, 32)
	retained, parent, child := hasher.Compute("retained"), hasher.Compute("ordinary parent"), hasher.Compute("ordinary child")
	resultStore.InitProcessedResults(retained, nil)
	resultStore.InitProcessedResults(parent, nil)
	resultStore.InitProcessedResults(child, parent)
	add := func(owner, original []byte, nonce uint64, amount int64) ([]byte, *smartContractResult.SmartContractResult) {
		t.Helper()
		result := &smartContractResult.SmartContractResult{
			Nonce: nonce, Value: big.NewInt(amount), SndAddr: source, RcvAddr: beneficiary,
			PrevTxHash: owner, OriginalTxHash: original, GasPrice: 2,
		}
		hash, e := core.CalculateHash(codec, hasher, result)
		require.NoError(t, e)
		require.NoError(t, resultStore.AddIntermediateTransactions([]data.TransactionHandler{result}, owner))
		return hash, result
	}
	retainedHash, retainedResult := add(retained, retained, 2, 10)
	parentHash, _ := add(parent, parent, 3, 20)
	childHash, _ := add(child, parent, 4, 30)
	require.Equal(t, [][]byte{retainedHash, parentHash, childHash}, order.GetItems())
	require.Len(t, resultStore.GetAllCurrentFinishedTxs(), 3)

	removed := resultStore.RemoveProcessedResults(parent)
	require.ElementsMatch(t, [][]byte{parentHash, childHash}, removed)
	// The owning block path removes the same collected result hashes from
	// its execution-order collector along with the speculative receipts.
	order.RemoveMultiple(removed)
	require.Equal(t, [][]byte{retainedHash}, order.GetItems())
	require.Equal(t, map[string]data.TransactionHandler{string(retainedHash): retainedResult}, resultStore.GetAllCurrentFinishedTxs())
	require.Equal(t, []*block.MiniBlock{
		{SenderShardID: 0, ReceiverShardID: 0, Type: block.SmartContractResultBlock, TxHashes: [][]byte{retainedHash}},
	}, resultStore.CreateAllInterMiniBlocks())
	resultStore.SaveCurrentIntermediateTxToStorage()
	raw, err := chain.Get(dataRetriever.UnsignedTransactionUnit, retainedHash)
	require.NoError(t, err)
	expected, err := codec.Marshal(retainedResult)
	require.NoError(t, err)
	require.Equal(t, expected, raw)
}
