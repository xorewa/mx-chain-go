package postprocess

import (
	"bytes"
	"math/big"
	"sort"
	"testing"

	"github.com/multiversx/mx-chain-core-go/core"
	"github.com/multiversx/mx-chain-core-go/data"
	"github.com/multiversx/mx-chain-core-go/data/block"
	"github.com/multiversx/mx-chain-core-go/data/receipt"
	"github.com/multiversx/mx-chain-core-go/hashing/blake2b"
	"github.com/multiversx/mx-chain-core-go/marshal"
	"github.com/multiversx/mx-chain-go/dataRetriever"
	"github.com/multiversx/mx-chain-go/sharding"
	"github.com/multiversx/mx-chain-go/storage"
	"github.com/multiversx/mx-chain-go/storage/database"
	"github.com/multiversx/mx-chain-go/storage/storageunit"
	"github.com/multiversx/mx-chain-go/testscommon/economicsmocks"
	"github.com/stretchr/testify/require"
)

// Ordinary native receipt publication only. These are labelled synthetic
// ordinary output specimens, not evidence of execution or regulated settlement.
// No authenticated route, account mutation, or authority is constructed.
func TestQualFresh19OrdinaryReceiptRoundLifecycle(t *testing.T) {
	codec, hasher := &marshal.GogoProtoMarshalizer{}, blake2b.NewBlake2b()
	coord, err := sharding.NewMultiShardCoordinator(2, 1)
	require.NoError(t, err)
	dir := t.TempDir()
	open := func() *dataRetriever.ChainStorer {
		t.Helper()
		cache, err := storageunit.NewCache(storageunit.CacheConfig{Type: "LRU", Capacity: 100})
		require.NoError(t, err)
		db, err := database.NewLevelDB(dir, 1, 10, 4, 0)
		require.NoError(t, err)
		unit, err := storageunit.NewStorageUnit(cache, db)
		if err != nil {
			_ = db.Close()
		}
		require.NoError(t, err)
		store := dataRetriever.NewChainStorer()
		store.AddStorer(dataRetriever.ReceiptsUnit, unit)
		return store
	}
	newOwner := func(store *dataRetriever.ChainStorer) *oneMBPostProcessor {
		t.Helper()
		owner, err := NewOneMiniBlockPostProcessor(hasher, codec, coord, store,
			block.ReceiptBlock, dataRetriever.ReceiptsUnit, &economicsmocks.EconomicsHandlerMock{})
		require.NoError(t, err)
		return owner
	}
	origins := [][]byte{hasher.Compute("ordinary retained A"), hasher.Compute("ordinary speculative B"),
		hasher.Compute("ordinary child C"), hasher.Compute("ordinary retained D")}
	amounts := []int64{7, 13, 23, 31}
	records := make([]*receipt.Receipt, len(origins))
	hashes, wires := make([][]byte, len(origins)), make([][]byte, len(origins))
	for i := range origins {
		records[i] = &receipt.Receipt{Value: big.NewInt(amounts[i]), SndAddr: bytes.Repeat([]byte{byte(10 + i)}, 32),
			TxHash: origins[i], Data: []byte("ordinary receipt output")}
		wires[i], err = codec.Marshal(records[i])
		require.NoError(t, err)
		hashes[i], err = core.CalculateHash(codec, hasher, records[i])
		require.NoError(t, err)
	}
	wantMini := func(indices ...int) []*block.MiniBlock {
		t.Helper()
		keys := make([][]byte, 0, len(indices))
		for _, i := range indices {
			keys = append(keys, hashes[i])
		}
		sort.Slice(keys, func(i, j int) bool { return bytes.Compare(keys[i], keys[j]) < 0 })
		return []*block.MiniBlock{{SenderShardID: 1, ReceiverShardID: 1, Type: block.ReceiptBlock, TxHashes: keys}}
	}
	checkDisk := func(store *dataRetriever.ChainStorer) {
		t.Helper()
		for _, i := range []int{0, 3} {
			raw, err := store.Get(dataRetriever.ReceiptsUnit, hashes[i])
			require.NoError(t, err)
			require.Equal(t, wires[i], raw)
			decoded := &receipt.Receipt{}
			require.NoError(t, codec.Unmarshal(decoded, raw))
			require.Equal(t, records[i], decoded)
			t.Logf("ordinary receipt %d %x %x", i, hashes[i], raw)
		}
		for _, i := range []int{1, 2} {
			require.ErrorIs(t, store.Has(dataRetriever.ReceiptsUnit, hashes[i]), storage.ErrKeyNotFound)
		}
	}
	func() {
		store := open()
		defer func() { require.NoError(t, store.CloseAll()) }()
		owner := newOwner(store)
		for i, key := range origins {
			var parent []byte
			if i == 2 {
				parent = origins[1]
			}
			owner.InitProcessedResults(key, parent)
			require.NoError(t, owner.AddIntermediateTransactions([]data.TransactionHandler{records[i]}, key))
		}
		require.Equal(t, wantMini(0, 1, 2, 3), owner.CreateAllInterMiniBlocks())
		require.ElementsMatch(t, [][]byte{hashes[1], hashes[2]}, owner.RemoveProcessedResults(origins[1]))
		require.Empty(t, owner.RemoveProcessedResults(origins[1]))
		require.Equal(t, map[string]data.TransactionHandler{string(hashes[0]): records[0], string(hashes[3]): records[3]},
			owner.GetAllCurrentFinishedTxs())
		require.Equal(t, wantMini(0, 3), owner.CreateAllInterMiniBlocks())
		require.NoError(t, owner.VerifyInterMiniBlocks(&block.Body{MiniBlocks: wantMini(0, 3)}))
		published, err := owner.CreateMarshalledData([][]byte{hashes[3], hashes[0]})
		require.NoError(t, err)
		require.Equal(t, [][]byte{wires[3], wires[0]}, published)
		owner.SaveCurrentIntermediateTxToStorage()
		checkDisk(store)
		owner.CreateBlockStarted()
		require.Empty(t, owner.GetAllCurrentFinishedTxs())
		require.Empty(t, owner.CreateAllInterMiniBlocks())
		checkDisk(store)
	}()
	store := open()
	defer func() { require.NoError(t, store.CloseAll()) }()
	fresh := newOwner(store)
	require.Empty(t, fresh.GetAllCurrentFinishedTxs())
	require.Empty(t, fresh.CreateAllInterMiniBlocks())
	checkDisk(store)
}
