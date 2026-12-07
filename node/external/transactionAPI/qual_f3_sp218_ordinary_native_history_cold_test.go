package transactionAPI

import (
	"bytes"
	"encoding/hex"
	"errors"
	"math"
	"math/big"
	"path/filepath"
	"testing"

	"github.com/multiversx/mx-chain-core-go/core/pubkeyConverter"
	"github.com/multiversx/mx-chain-core-go/data"
	"github.com/multiversx/mx-chain-core-go/data/block"
	"github.com/multiversx/mx-chain-core-go/data/smartContractResult"
	"github.com/multiversx/mx-chain-core-go/data/transaction"
	nonceConverter "github.com/multiversx/mx-chain-core-go/data/typeConverters/uint64ByteSlice"
	"github.com/multiversx/mx-chain-core-go/hashing"
	"github.com/multiversx/mx-chain-core-go/hashing/blake2b"
	"github.com/multiversx/mx-chain-core-go/marshal"
	"github.com/multiversx/mx-chain-go/config"
	"github.com/multiversx/mx-chain-go/dataRetriever"
	"github.com/multiversx/mx-chain-go/dblookupext"
	"github.com/multiversx/mx-chain-go/dblookupext/disabled"
	historyFactory "github.com/multiversx/mx-chain-go/dblookupext/factory"
	"github.com/multiversx/mx-chain-go/storage/cache"
	"github.com/multiversx/mx-chain-go/storage/database"
	"github.com/multiversx/mx-chain-go/storage/storageunit"
	"github.com/multiversx/mx-chain-go/testscommon/marshallerMock"
	datafield "github.com/multiversx/mx-chain-vm-common-go/parsers/dataField"
	"github.com/stretchr/testify/require"
)

// A retained ordinary pre-Supernova historical transaction and its SCR use
// the production history writer, native epoch stores and actual data parser.
// This is an offline persistence/display fixture, not a submitted transaction
// or proof of an executed or finalized network operation.
func TestQualF3SP218OrdinaryNativeHistoryProducerColdDisplay(t *testing.T) {
	const epoch, shard = uint32(9), uint32(1)
	mar, hasher := &marshal.GogoProtoMarshalizer{}, blake2b.NewBlake2b()
	addressConverter, err := pubkeyConverter.NewBech32PubkeyConverter(32, "erd")
	require.NoError(t, err)
	sender, receiver := bytes.Repeat([]byte{0x31}, 32), bytes.Repeat([]byte{0x33}, 32)
	token := "TOK-123456"
	call := []byte("ESDTTransfer@" + hex.EncodeToString([]byte(token)) + "@07")
	tx := &transaction.Transaction{Nonce: 12, Value: big.NewInt(0), SndAddr: sender, RcvAddr: receiver,
		GasPrice: 100, GasLimit: 800, Data: call}
	encode := func(value interface{}) []byte {
		t.Helper()
		raw, err := mar.Marshal(value)
		require.NoError(t, err)
		return raw
	}
	txRaw := encode(tx)
	txHash := hasher.Compute(string(txRaw))
	scr := &smartContractResult.SmartContractResult{Nonce: 13, Value: big.NewInt(0), SndAddr: receiver,
		RcvAddr: sender, OriginalTxHash: txHash, PrevTxHash: txHash, Data: call}
	scrRaw := encode(scr)
	scrHash := hasher.Compute(string(scrRaw))
	mbTx := &block.MiniBlock{Type: block.TxBlock, SenderShardID: shard, ReceiverShardID: shard, TxHashes: [][]byte{txHash}}
	mbSCR := &block.MiniBlock{Type: block.SmartContractResultBlock, SenderShardID: shard, ReceiverShardID: shard, TxHashes: [][]byte{scrHash}}
	body := &block.Body{MiniBlocks: []*block.MiniBlock{mbTx, mbSCR}}
	header := &block.Header{ShardID: shard, Epoch: epoch, Nonce: 21, Round: 34}
	headerHash := hasher.Compute(string(encode(header)))
	dir := t.TempDir()
	open := func() (*dataRetriever.ChainStorer, dblookupext.HistoryRepository) {
		t.Helper()
		return qualOrdinaryNativeHistoryStore(t, dir, epoch, shard, mar, hasher)
	}
	store, history := open()
	t.Cleanup(func() {
		if store != nil {
			require.NoError(t, store.CloseAll())
		}
	})
	for _, item := range []struct {
		unit     dataRetriever.UnitType
		key, raw []byte
	}{{dataRetriever.TransactionUnit, txHash, txRaw}, {dataRetriever.UnsignedTransactionUnit, scrHash, scrRaw}} {
		storer, err := store.GetStorer(item.unit)
		require.NoError(t, err)
		require.NoError(t, storer.PutInEpoch(item.key, item.raw, epoch))
	}
	var readDecoder marshal.Marshalizer = mar
	makeProcessor := func(source dblookupext.HistoryRepository, storage dataRetriever.StorageService) *apiTransactionProcessor {
		t.Helper()
		args := createMockArgAPITransactionProcessor()
		args.HistoryRepository, args.StorageService, args.Marshalizer = source, storage, readDecoder
		args.AddressPubKeyConverter = addressConverter
		args.DataFieldParser, err = datafield.NewOperationDataFieldParser(&datafield.ArgsOperationDataFieldParser{
			AddressLength: addressConverter.Len(), Marshalizer: mar, RelayedTransactionsV1V2DisableEpoch: math.MaxUint32,
		})
		require.NoError(t, err)
		proc, err := NewAPITransactionProcessor(args)
		require.NoError(t, err)
		return proc
	}
	txText, scrText := hex.EncodeToString(txHash), hex.EncodeToString(scrHash)
	// The records exist in their local storage units, but their history
	// index is not yet available to an ordinary read.
	rows, err := makeProcessor(history, store).GetSCRsByTxHash(txText, scrText)
	require.Error(t, err)
	require.Nil(t, rows)
	disabledHistory, err := disabled.NewNilHistoryRepository()
	require.NoError(t, err)
	rows, err = makeProcessor(disabledHistory, store).GetSCRsByTxHash(txText, scrText)
	require.ErrorIs(t, err, ErrDBLookExtensionIsNotEnabled)
	require.Nil(t, rows)

	require.NoError(t, history.RecordBlock(headerHash, header, body,
		map[string]data.TransactionHandler{string(scrHash): scr}, nil, nil, nil))
	// A local read-side owner may have the transaction and history index
	// but no SCR storage unit. The optional result request must expose the
	// existing unavailable result, while the plain transaction is readable.
	txOnly := dataRetriever.NewChainStorer()
	txStore, err := store.GetStorer(dataRetriever.TransactionUnit)
	require.NoError(t, err)
	txOnly.AddStorer(dataRetriever.TransactionUnit, txStore)
	partial := makeProcessor(history, txOnly)
	plain, err := partial.GetTransaction(txText, false)
	require.NoError(t, err)
	require.Equal(t, txText, plain.Hash)
	full, err := partial.GetTransaction(txText, true)
	require.ErrorIs(t, err, errCannotLoadContractResults)
	require.Nil(t, full)
	// An ordinary decoder outage does not turn valid retained bytes into
	// an alternate or partial historical result.
	unavailable := errors.New("ordinary history decoder unavailable")
	readDecoder = &marshallerMock.MarshalizerStub{MarshalCalled: mar.Marshal,
		UnmarshalCalled: func(interface{}, []byte) error { return unavailable }}
	view, err := makeProcessor(history, store).GetTransaction(txText, false)
	require.ErrorIs(t, err, unavailable)
	require.Nil(t, view)
	readDecoder = mar

	assertDisplay := func() {
		t.Helper()
		proc := makeProcessor(history, store)
		view, err := proc.GetTransaction(txText, false)
		require.NoError(t, err)
		require.Equal(t, txText, view.Hash)
		require.Equal(t, tx.Nonce, view.Nonce)
		require.Equal(t, call, view.Data)
		require.Equal(t, epoch, view.Epoch)
		require.Equal(t, header.GetNonce(), view.BlockNonce)
		require.Equal(t, header.GetRound(), view.Round)
		require.Equal(t, hex.EncodeToString(headerHash), view.BlockHash)
		require.Equal(t, []string{token}, view.Tokens)
		require.Equal(t, []string{"7"}, view.ESDTValues)
		require.Empty(t, view.SmartContractResults)
		geo, err := history.GetMiniblockMetadataByTxHash(txHash)
		require.NoError(t, err)
		require.Equal(t, hasher.Compute(string(encode(mbTx))), geo.MiniblockHash)
		rows, err := proc.GetSCRsByTxHash(txText, "ordinary text")
		require.Error(t, err)
		require.Nil(t, rows)
		rows, err = proc.GetSCRsByTxHash("ordinary text", scrText)
		require.Error(t, err)
		require.Nil(t, rows)
		rows, err = proc.GetSCRsByTxHash(txText, scrText)
		require.NoError(t, err)
		require.Len(t, rows, 1)
		require.Equal(t, scrText, rows[0].Hash)
		require.Equal(t, txText, rows[0].OriginalTxHash)
		require.Equal(t, txText, rows[0].PrevTxHash)
		require.Equal(t, scr.Nonce, rows[0].Nonce)
		require.Equal(t, string(call), rows[0].Data)
		require.Equal(t, []string{token}, rows[0].Tokens)
		require.Equal(t, []string{"7"}, rows[0].ESDTValues)
		fullView, err := proc.GetTransaction(txText, true)
		require.NoError(t, err)
		require.Equal(t, txText, fullView.Hash)
		require.Len(t, fullView.SmartContractResults, 1)
		require.Equal(t, rows[0], fullView.SmartContractResults[0])
	}
	assertDisplay()
	require.NoError(t, store.CloseAll())
	store = nil
	store, history = open()
	assertDisplay()
}

// qualOrdinaryNativeHistoryStore uses the native factory's static and
// epoch storage ownership for an offline ordinary history fixture.
func qualOrdinaryNativeHistoryStore(t *testing.T, dir string, epoch, shard uint32, mar marshal.Marshalizer, hasher hashing.Hasher, extra ...dataRetriever.UnitType) (*dataRetriever.ChainStorer, dblookupext.HistoryRepository) {
	t.Helper()
	units := []dataRetriever.UnitType{
		dataRetriever.TransactionUnit, dataRetriever.UnsignedTransactionUnit, dataRetriever.RewardTransactionUnit,
		dataRetriever.ESDTSuppliesUnit, dataRetriever.TxLogsUnit, dataRetriever.MiniBlockUnit,
		dataRetriever.RoundHdrHashDataUnit, dataRetriever.MiniblocksMetadataUnit, dataRetriever.EpochByHashUnit,
		dataRetriever.MiniblockHashByTxHashUnit, dataRetriever.ResultsHashesByTxHashUnit,
	}
	units = append(units, extra...)
	store := dataRetriever.NewChainStorer()
	for _, unit := range units {
		switch unit {
		case dataRetriever.ESDTSuppliesUnit, dataRetriever.RoundHdrHashDataUnit, dataRetriever.EpochByHashUnit, dataRetriever.MiniblockHashByTxHashUnit:
			// Same static unit ownership as the native storage factory.
			cached, err := cache.NewLRUCache(10)
			require.NoError(t, err)
			db, err := database.NewLevelDB(filepath.Join(dir, unit.String()), 1, 1, 10, 0)
			require.NoError(t, err)
			storer, err := storageunit.NewStorageUnit(cached, db)
			require.NoError(t, err)
			store.AddStorer(unit, storer)
		default:
			store.AddStorer(unit, qualNativeResultSourceStorer(t, dir, unit, epoch))
		}
	}
	args := createMockArgAPITransactionProcessor()
	factory, err := historyFactory.NewHistoryRepositoryFactory(&historyFactory.ArgsHistoryRepositoryFactory{
		SelfShardID: shard, Config: config.DbLookupExtensionsConfig{Enabled: true}, Store: store,
		Marshalizer: mar, Hasher: hasher, Uint64ByteSliceConverter: nonceConverter.NewBigEndianConverter(), DataPool: args.DataPool,
	})
	require.NoError(t, err)
	history, err := factory.Create()
	require.NoError(t, err)
	return store, history
}
