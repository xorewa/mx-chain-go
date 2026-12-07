package transactionAPI

import (
	"bytes"
	"encoding/hex"
	"fmt"
	"math/big"
	"path/filepath"
	"testing"

	"github.com/multiversx/mx-chain-core-go/data/receipt"
	"github.com/multiversx/mx-chain-core-go/data/smartContractResult"
	"github.com/multiversx/mx-chain-core-go/data/transaction"
	"github.com/multiversx/mx-chain-core-go/hashing/blake2b"
	"github.com/multiversx/mx-chain-core-go/marshal"
	"github.com/multiversx/mx-chain-go/common"
	"github.com/multiversx/mx-chain-go/common/statistics/disabled"
	"github.com/multiversx/mx-chain-go/dataRetriever"
	"github.com/multiversx/mx-chain-go/storage"
	"github.com/multiversx/mx-chain-go/storage/database"
	storageMock "github.com/multiversx/mx-chain-go/storage/mock"
	"github.com/multiversx/mx-chain-go/storage/pruning"
	"github.com/multiversx/mx-chain-go/storage/storageunit"
	"github.com/multiversx/mx-chain-go/testscommon"
	"github.com/stretchr/testify/require"
)

func qualNativeResultSourceStorer(t *testing.T, root string, unit dataRetriever.UnitType, epoch uint32) *pruning.PruningStorer {
	t.Helper()
	epochs := pruning.EpochArgs{StartingEpoch: epoch, NumOfEpochsToKeep: 2, NumOfActivePersisters: 2}
	storer, err := pruning.NewPruningStorer(pruning.StorerArgs{
		PruningEnabled: true, Identifier: unit.String(),
		ShardCoordinator: storageMock.NewShardCoordinatorMock(0, 2),
		PathManager: &testscommon.PathManagerStub{PathForEpochCalled: func(_ string, epoch uint32, unit string) string {
			return filepath.Join(root, unit, fmt.Sprint(epoch))
		}},
		CacheConf: storageunit.CacheConfig{Type: storageunit.LRUCache, Capacity: 10, Shards: 1},
		PersisterFactory: &storageMock.PersisterFactoryStub{CreateCalled: func(path string) (storage.Persister, error) {
			return database.NewLevelDB(path, 1, 1, 10, 0)
		}},
		Notifier:   &storageMock.EpochStartNotifierStub{},
		EpochsData: epochs, PersistersTracker: pruning.NewPersistersTracker(epochs),
		OldDataCleanerProvider: &testscommon.OldDataCleanerProviderStub{ShouldCleanCalled: func() bool { return true }},
		CustomDatabaseRemover:  &testscommon.CustomDatabaseRemoverStub{ShouldRemoveCalled: func(string, uint32) bool { return true }},
		MaxBatchSize:           1, StateStatsHandler: disabled.NewStateStatistics(),
	})
	require.NoError(t, err)
	return storer
}

// F4 independent ordinary observation model C uses two distinct records,
// scalar values 7/12 and independent original/previous identities. This
// adapter exercises only the model's capture/readback DATA premise: native
// hashing maps the illustrative labels to real fixture keys. The source
// status, membership, economic evidence and completion assertions are NOT
// supplied by these stored records or exercised here.
func TestQualF3SP280OrdinaryNativeResultOwnerColdRead(t *testing.T) {
	const epoch = uint32(7)
	mar, hasher := &marshal.GogoProtoMarshalizer{}, blake2b.NewBlake2b()
	sender, receiver := bytes.Repeat([]byte{0x31}, 32), bytes.Repeat([]byte{0x33}, 32)
	results := []*smartContractResult.SmartContractResult{
		{Nonce: 11, Value: big.NewInt(7), SndAddr: sender, RcvAddr: receiver,
			OriginalTxHash: hasher.Compute("ordinary-original-A"), PrevTxHash: hasher.Compute("ordinary-previous-A")},
		{Nonce: 12, Value: big.NewInt(12), SndAddr: sender, RcvAddr: receiver,
			OriginalTxHash: hasher.Compute("ordinary-original-B"), PrevTxHash: hasher.Compute("ordinary-previous-B")},
	}
	// The receipt is its own native record and retains its own TxHash.
	receipts := []*receipt.Receipt{
		{Value: big.NewInt(7), SndAddr: sender, TxHash: results[0].OriginalTxHash, Data: []byte("ordinary receipt A")},
		{Value: big.NewInt(12), SndAddr: sender, TxHash: results[1].OriginalTxHash, Data: []byte("ordinary receipt B")},
	}
	receiptUnits := []dataRetriever.UnitType{dataRetriever.UnsignedTransactionUnit, dataRetriever.ReceiptsUnit}
	receiptRounds := []uint64{4, 8}
	dir := t.TempDir()
	open := func() *dataRetriever.ChainStorer {
		t.Helper()
		store := dataRetriever.NewChainStorer()
		for _, unit := range receiptUnits {
			store.AddStorer(unit, qualNativeResultSourceStorer(t, dir, unit, epoch))
		}
		return store
	}
	store := open()
	t.Cleanup(func() {
		if store != nil {
			require.NoError(t, store.CloseAll())
		}
	})
	writeRecord := func(unit dataRetriever.UnitType, value interface{}) []byte {
		t.Helper()
		raw, err := mar.Marshal(value)
		require.NoError(t, err)
		key := hasher.Compute(string(raw))
		s, err := store.GetStorer(unit)
		require.NoError(t, err)
		require.NoError(t, s.PutInEpoch(key, raw, epoch))
		return key
	}
	var scrKeys, receiptKeys [][]byte
	for i := range results {
		scrKeys = append(scrKeys, writeRecord(dataRetriever.UnsignedTransactionUnit, results[i]))
		receiptKeys = append(receiptKeys, writeRecord(receiptUnits[i], receipts[i]))
	}

	read := func(order []int) {
		t.Helper()
		args := createMockArgAPITransactionProcessor()
		args.Marshalizer, args.StorageService = mar, store
		args.EnableRoundsHandler = &testscommon.EnableRoundsHandlerStub{IsFlagEnabledInRoundCalled: func(flag common.EnableRoundFlag, round uint64) bool {
			require.Equal(t, common.SupernovaRoundFlag, flag)
			return round == receiptRounds[1]
		}}
		processor, err := NewAPITransactionProcessor(args)
		require.NoError(t, err)
		owner := processor.transactionResultsProcessor
		for _, i := range order {
			key := bytes.Clone(scrKeys[i])
			record, err := owner.getScrFromStorage(key, epoch)
			require.NoError(t, err)
			require.Equal(t, nativeResultReadLocation{unit: dataRetriever.UnsignedTransactionUnit, epoch: epoch, lookupKey: scrKeys[i]}, record.location)
			require.Equal(t, results[i], record.value)
			key[0] ^= 1
			require.Equal(t, scrKeys[i], record.location.lookupKey)
			record.value.Value.SetInt64(999)
			rec, err := owner.getReceiptFromStorage(receiptKeys[i], epoch, receiptRounds[i])
			require.NoError(t, err)
			require.Equal(t, nativeResultReadLocation{unit: receiptUnits[i], epoch: epoch, lookupKey: receiptKeys[i]}, rec.location)
			require.Equal(t, hex.EncodeToString(receipts[i].TxHash), rec.value.TxHash)
			require.Equal(t, receipts[i].Value, rec.value.Value)
			rec.value.Value.SetInt64(999)
			tx := &transaction.ApiTransactionResult{}
			require.NoError(t, owner.putReceiptInTransaction(tx, receiptKeys[i], epoch, receiptRounds[i]))
			require.Equal(t, receipts[i].Value, tx.Receipt.Value)
		}
		published, err := owner.getSmartContractResultsInTransactionByHashesAndEpoch(scrKeys, epoch)
		require.NoError(t, err)
		require.Len(t, published, 2)
		for i, row := range published {
			require.Equal(t, hex.EncodeToString(scrKeys[i]), row.Hash)
			require.Equal(t, hex.EncodeToString(results[i].OriginalTxHash), row.OriginalTxHash)
			require.Equal(t, hex.EncodeToString(results[i].PrevTxHash), row.PrevTxHash)
			require.Equal(t, results[i].Value, row.Value)
		}
	}
	read([]int{0, 1})
	require.NoError(t, store.CloseAll())
	store = nil
	store = open()
	read([]int{1, 0})
}
