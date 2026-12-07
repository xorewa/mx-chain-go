package dblookupext_test

import (
	"math/big"
	"path/filepath"
	"testing"

	"github.com/multiversx/mx-chain-core-go/core"
	"github.com/multiversx/mx-chain-core-go/data"
	"github.com/multiversx/mx-chain-core-go/data/block"
	"github.com/multiversx/mx-chain-core-go/data/receipt"
	"github.com/multiversx/mx-chain-core-go/data/smartContractResult"
	"github.com/multiversx/mx-chain-core-go/data/transaction"
	"github.com/multiversx/mx-chain-core-go/data/typeConverters/uint64ByteSlice"
	"github.com/multiversx/mx-chain-core-go/hashing/sha256"
	"github.com/multiversx/mx-chain-core-go/marshal"
	"github.com/multiversx/mx-chain-go/config"
	"github.com/multiversx/mx-chain-go/dataRetriever"
	"github.com/multiversx/mx-chain-go/dblookupext"
	historyFactory "github.com/multiversx/mx-chain-go/dblookupext/factory"
	"github.com/multiversx/mx-chain-go/storage/cache"
	"github.com/multiversx/mx-chain-go/storage/database"
	"github.com/multiversx/mx-chain-go/storage/storageunit"
	poolMock "github.com/multiversx/mx-chain-go/testscommon/dataRetriever"
	"github.com/stretchr/testify/require"
)

// This exercises normal historical reporting only: already-formed inert logs
// are local fixture data, not transactions, authority or chain operations.
// Close each real local database and use a fresh factory and fresh caches to
// read ordinary supply and history from the retained bytes.
func TestQualSP218OrdinarySupplyHistoryReopen(t *testing.T) {
	dir := t.TempDir()
	codec := &marshal.GogoProtoMarshalizer{}
	hasher := sha256.NewSha256()
	const token = "SAMPLE-abcdef"
	const epoch uint32 = 0
	units := []dataRetriever.UnitType{
		dataRetriever.ESDTSuppliesUnit, dataRetriever.TxLogsUnit,
		dataRetriever.MiniBlockUnit, dataRetriever.RoundHdrHashDataUnit,
		dataRetriever.MiniblocksMetadataUnit, dataRetriever.EpochByHashUnit,
		dataRetriever.MiniblockHashByTxHashUnit, dataRetriever.ResultsHashesByTxHashUnit,
	}
	withRepo := func(fn func(*dataRetriever.ChainStorer, dblookupext.HistoryRepository)) {
		t.Helper()
		store := dataRetriever.NewChainStorer()
		defer func() { require.NoError(t, store.CloseAll()) }()
		for _, unit := range units {
			cacher, err := cache.NewLRUCache(16)
			require.NoError(t, err)
			db, err := database.NewSerialDB(filepath.Join(dir, unit.String()), 1, 10, 4, 0)
			require.NoError(t, err)
			storer, err := storageunit.NewStorageUnit(cacher, db)
			require.NoError(t, err)
			store.AddStorer(unit, storer)
		}
		factory, err := historyFactory.NewHistoryRepositoryFactory(&historyFactory.ArgsHistoryRepositoryFactory{
			SelfShardID: 0, Config: config.DbLookupExtensionsConfig{Enabled: true},
			Store: store, Marshalizer: codec, Hasher: hasher,
			Uint64ByteSliceConverter: uint64ByteSlice.NewBigEndianConverter(),
			DataPool:                 &poolMock.PoolsHolderMock{},
		})
		require.NoError(t, err)
		repo, err := factory.Create()
		require.NoError(t, err)
		require.True(t, repo.IsEnabled())
		fn(store, repo)
	}

	requireSupply := func(t *testing.T, repo dblookupext.HistoryRepository, supply, minted, burned int64) {
		t.Helper()
		got, err := repo.GetESDTSupply(token)
		require.NoError(t, err)
		require.Equal(t, big.NewInt(supply), got.Supply)
		require.Equal(t, big.NewInt(minted), got.Minted)
		require.Equal(t, big.NewInt(burned), got.Burned)
	}
	type entry struct {
		headerHash, txHash []byte
		header             *block.Header
		body               *block.Body
		log                *transaction.Log
		receiptHash        []byte
		resultHash         []byte
	}
	makeEntry := func(nonce, round uint64, operation string, quantity int64) entry {
		txHash := hasher.Compute("ordinary report " + operation)
		return entry{
			headerHash: hasher.Compute("ordinary header " + operation),
			txHash:     txHash,
			header:     &block.Header{Epoch: epoch, Nonce: nonce, Round: round, ShardID: 0},
			body: &block.Body{MiniBlocks: []*block.MiniBlock{{
				Type: block.TxBlock, SenderShardID: 0, ReceiverShardID: 0,
				TxHashes: [][]byte{txHash},
			}}},
			log: &transaction.Log{Events: []*transaction.Event{{
				Identifier: []byte(operation),
				Topics:     [][]byte{[]byte(token), nil, big.NewInt(quantity).Bytes()},
			}}},
		}
	}
	first := makeEntry(5, 30, core.BuiltInFunctionESDTLocalMint, 40)
	second := makeEntry(6, 31, core.BuiltInFunctionESDTLocalBurn, 10)
	first.receiptHash = hasher.Compute("ordinary receipt data")
	second.resultHash = hasher.Compute("ordinary result data")
	// A peer miniblock is not part of the ordinary token history index.
	peer := &block.MiniBlock{Type: block.PeerBlock, SenderShardID: 0, ReceiverShardID: 0}
	first.body.MiniBlocks = append(first.body.MiniBlocks, peer)
	peerHash, err := core.CalculateHash(codec, hasher, peer)
	require.NoError(t, err)
	record := func(t *testing.T, store *dataRetriever.ChainStorer, repo dblookupext.HistoryRepository, row entry) {
		t.Helper()
		bytes, err := codec.Marshal(row.log)
		require.NoError(t, err)
		require.NoError(t, store.Put(dataRetriever.TxLogsUnit, row.txHash, bytes))
		logs := []data.LogDataHandler{&transaction.LogData{TxHash: string(row.txHash), Log: row.log}}
		var receipts, results map[string]data.TransactionHandler
		if row.receiptHash != nil {
			receipts = map[string]data.TransactionHandler{
				string(row.receiptHash): &receipt.Receipt{TxHash: row.txHash},
			}
		}
		if row.resultHash != nil {
			results = map[string]data.TransactionHandler{
				string(row.resultHash): &smartContractResult.SmartContractResult{OriginalTxHash: row.txHash},
			}
		}
		require.NoError(t, repo.RecordBlock(row.headerHash, row.header, row.body, results, receipts, nil, logs))
	}

	withRepo(func(store *dataRetriever.ChainStorer, repo dblookupext.HistoryRepository) {
		requireSupply(t, repo, 0, 0, 0)
		record(t, store, repo, first)
		requireSupply(t, repo, 40, 40, 0)
		record(t, store, repo, second)
		requireSupply(t, repo, 30, 40, 10)
	})
	withRepo(func(store *dataRetriever.ChainStorer, repo dblookupext.HistoryRepository) {
		requireSupply(t, repo, 30, 40, 10)
		for _, row := range []entry{first, second} {
			metadata, err := repo.GetMiniblockMetadataByTxHash(row.txHash)
			require.NoError(t, err)
			require.Equal(t, row.headerHash, metadata.HeaderHash)
			require.Equal(t, row.header.Nonce, metadata.HeaderNonce)
			require.Equal(t, row.header.Round, metadata.Round)
			require.Equal(t, epoch, metadata.Epoch)
			actualEpoch, err := repo.GetEpochByHash(row.headerHash)
			require.NoError(t, err)
			require.Equal(t, epoch, actualEpoch)
			byRound, err := store.Get(dataRetriever.RoundHdrHashDataUnit, uint64ByteSlice.NewBigEndianConverter().ToByteSlice(row.header.Round))
			require.NoError(t, err)
			require.Equal(t, row.headerHash, byRound)
		}
		actualEpoch, err := repo.GetEpochByHash(peerHash)
		require.Error(t, err)
		require.Zero(t, actualEpoch)
		receiptRow, err := repo.GetResultsHashesByTxHash(first.txHash, epoch)
		require.NoError(t, err)
		require.Equal(t, first.receiptHash, receiptRow.ReceiptsHash)
		require.Empty(t, receiptRow.ScResultsHashesAndEpoch)
		resultRow, err := repo.GetResultsHashesByTxHash(second.txHash, epoch)
		require.NoError(t, err)
		require.Empty(t, resultRow.ReceiptsHash)
		require.Len(t, resultRow.ScResultsHashesAndEpoch, 1)
		require.Equal(t, epoch, resultRow.ScResultsHashesAndEpoch[0].Epoch)
		require.Equal(t, [][]byte{second.resultHash}, resultRow.ScResultsHashesAndEpoch[0].ScResultsHashes)
	})
	withRepo(func(_ *dataRetriever.ChainStorer, repo dblookupext.HistoryRepository) {
		require.NoError(t, repo.RevertBlock(second.header, second.body))
		requireSupply(t, repo, 40, 40, 0)
	})
	withRepo(func(_ *dataRetriever.ChainStorer, repo dblookupext.HistoryRepository) {
		requireSupply(t, repo, 40, 40, 0)
	})
}
