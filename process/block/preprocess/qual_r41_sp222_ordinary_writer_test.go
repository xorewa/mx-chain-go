package preprocess

import (
	"bytes"
	"math/big"
	"path/filepath"
	"testing"

	"github.com/multiversx/mx-chain-core-go/data"
	"github.com/multiversx/mx-chain-core-go/data/block"
	"github.com/multiversx/mx-chain-core-go/data/transaction"
	"github.com/multiversx/mx-chain-core-go/hashing/blake2b"
	"github.com/multiversx/mx-chain-core-go/marshal"
	"github.com/stretchr/testify/require"

	"github.com/multiversx/mx-chain-go/dataRetriever"
	"github.com/multiversx/mx-chain-go/storage/storageunit"
)

// Exercise the actual native transaction writer and a fresh persistent read.
// The ordinary tx is never submitted, signed, or executed by this test.
func TestQualR41SP222OrdinaryTransactionWriter(t *testing.T) {
	path := filepath.Join(t.TempDir(), "transactions")
	open := func() *dataRetriever.ChainStorer {
		t.Helper()
		cache, err := storageunit.NewCache(storageunit.CacheConfig{Type: storageunit.LRUCache, Capacity: 100})
		require.NoError(t, err)
		db, err := storageunit.NewDB(storageunit.ArgDB{DBType: storageunit.LvlDBSerial, Path: path, BatchDelaySeconds: 1, MaxBatchSize: 1, MaxOpenFiles: 10})
		require.NoError(t, err)
		unit, err := storageunit.NewStorageUnit(cache, db)
		require.NoError(t, err)
		store := dataRetriever.NewChainStorer()
		store.AddStorer(dataRetriever.TransactionUnit, unit)
		return store
	}
	store := open()
	t.Cleanup(func() {
		if store != nil {
			require.NoError(t, store.CloseAll())
		}
	})
	args := createDefaultTransactionsProcessorArgs()
	mar, hash := &marshal.GogoProtoMarshalizer{}, blake2b.NewBlake2b()
	args.Store, args.Marshalizer, args.Hasher = store, mar, hash
	writer, err := NewTransactionPreprocessor(args)
	require.NoError(t, err)
	tx := &transaction.Transaction{Nonce: 7, Value: big.NewInt(3), GasLimit: 50000, GasPrice: 1, SndAddr: bytes.Repeat([]byte{1}, 32), RcvAddr: bytes.Repeat([]byte{2}, 32), Data: []byte("ordinary")}
	raw, err := mar.Marshal(tx)
	require.NoError(t, err)
	key := hash.Compute(string(raw))
	writer.AddTransactions([]data.TransactionHandler{tx})
	body := &block.Body{MiniBlocks: []*block.MiniBlock{{Type: block.TxBlock, SenderShardID: 0, ReceiverShardID: 1, TxHashes: [][]byte{key}}}}
	require.NoError(t, writer.SaveTxsToStorage(body))
	got, err := store.Get(dataRetriever.TransactionUnit, key)
	require.NoError(t, err)
	require.Equal(t, raw, got)
	require.NoError(t, store.CloseAll())
	store = nil
	store = open()
	got, err = store.Get(dataRetriever.TransactionUnit, key)
	require.NoError(t, err)
	require.Equal(t, raw, got)
	require.Equal(t, key, hash.Compute(string(got)))
	var decoded transaction.Transaction
	require.NoError(t, mar.Unmarshal(&decoded, got))
	require.Equal(t, tx.Nonce, decoded.Nonce)
	require.Equal(t, tx.Data, decoded.Data)
	require.Equal(t, tx.Value, decoded.Value)
}
