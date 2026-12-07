package transactionAPI

import (
	"bytes"
	"encoding/hex"
	"errors"
	"math/big"
	"testing"

	"github.com/multiversx/mx-chain-core-go/data/block"
	"github.com/multiversx/mx-chain-core-go/data/transaction"
	"github.com/multiversx/mx-chain-core-go/hashing/blake2b"
	"github.com/multiversx/mx-chain-core-go/marshal"
	"github.com/multiversx/mx-chain-go/common"
	"github.com/multiversx/mx-chain-go/dataRetriever"
	"github.com/multiversx/mx-chain-go/state"
	"github.com/multiversx/mx-chain-go/testscommon"
	"github.com/multiversx/mx-chain-go/testscommon/integrationtests"
	"github.com/multiversx/mx-chain-go/testscommon/marshallerMock"
	"github.com/stretchr/testify/require"
)

// Native ordinary V3 historical result display. The local fixture stores
// native result bytes at the same original writer unit/epoch/key; it does
// not run execution, consensus, a protected operation or claim settlement.
func TestQualF3SP218OrdinaryV3HistoryResultAvailability(t *testing.T) {
	const epoch, shard = uint32(12), uint32(1)
	const round, nonce = uint64(64), uint64(38)
	mar, hasher := &marshal.GogoProtoMarshalizer{}, blake2b.NewBlake2b()
	sender, receiver := bytes.Repeat([]byte{0x31}, 32), bytes.Repeat([]byte{0x33}, 32)
	accounts := integrationtests.CreateInMemoryShardAccountsDB()
	t.Cleanup(func() { require.NoError(t, accounts.Close()) })
	account, err := accounts.LoadAccount(sender)
	require.NoError(t, err)
	require.NoError(t, account.(state.UserAccountHandler).AddToBalance(big.NewInt(100)))
	require.NoError(t, accounts.SaveAccount(account))
	root, err := accounts.Commit()
	require.NoError(t, err)
	encode := func(value interface{}) []byte {
		t.Helper()
		raw, err := mar.Marshal(value)
		require.NoError(t, err)
		return raw
	}
	tx := &transaction.Transaction{Nonce: 10, Value: big.NewInt(7), SndAddr: sender, RcvAddr: receiver}
	raw := encode(tx)
	hash := hasher.Compute(string(raw))
	mb := &block.MiniBlock{Type: block.TxBlock, SenderShardID: shard, ReceiverShardID: shard, TxHashes: [][]byte{hash}}
	mbHash := hasher.Compute(string(encode(mb)))
	header := &block.HeaderV3{ShardID: shard, Epoch: epoch, Round: round, Nonce: nonce,
		LastExecutionResult: &block.ExecutionResultInfo{}}
	headerHash := hasher.Compute(string(encode(header)))
	result := &block.ExecutionResult{
		BaseExecutionResult: &block.BaseExecutionResult{HeaderHash: headerHash, HeaderEpoch: epoch,
			HeaderRound: round, HeaderNonce: nonce, RootHash: root},
		MiniBlockHeaders: []block.MiniBlockHeader{{Hash: mbHash, Type: block.TxBlock, SenderShardID: shard, ReceiverShardID: shard, TxCount: 1}},
	}
	dir := t.TempDir()
	store, history := qualOrdinaryNativeHistoryStore(t, dir, epoch, shard, mar, hasher, dataRetriever.ExecutionResultsUnit)
	t.Cleanup(func() {
		if store != nil {
			require.NoError(t, store.CloseAll())
		}
	})
	txWriter, err := store.GetStorer(dataRetriever.TransactionUnit)
	require.NoError(t, err)
	require.NoError(t, txWriter.PutInEpoch(hash, raw, epoch))
	require.NoError(t, history.RecordBlock(headerHash, header, &block.Body{MiniBlocks: []*block.MiniBlock{mb}}, nil, nil, nil, nil))
	makeProcessor := func(native dataRetriever.StorageService, decoder marshal.Marshalizer) *apiTransactionProcessor {
		t.Helper()
		args := createMockArgAPITransactionProcessor()
		args.HistoryRepository, args.StorageService, args.Marshalizer = history, native, decoder
		args.EnableRoundsHandler = &testscommon.EnableRoundsHandlerStub{
			IsFlagEnabledInRoundCalled: func(flag common.EnableRoundFlag, suppliedRound uint64) bool {
				return flag == common.SupernovaRoundFlag && suppliedRound == round
			},
		}
		p, err := NewAPITransactionProcessor(args)
		require.NoError(t, err)
		return p
	}
	meta, err := history.GetMiniblockMetadataByTxHash(hash)
	require.NoError(t, err)
	require.Equal(t, mbHash, meta.MiniblockHash)
	require.Equal(t, headerHash, meta.HeaderHash)
	// Genuine locally unavailable writer unit, then writer unit present
	// but ordinary result not yet published.
	txOnly := dataRetriever.NewChainStorer()
	txOnly.AddStorer(dataRetriever.TransactionUnit, txWriter)
	txText := hex.EncodeToString(hash)
	for _, native := range []dataRetriever.StorageService{txOnly, store} {
		display, err := makeProcessor(native, mar).GetTransaction(txText, false)
		require.Error(t, err)
		require.Nil(t, display)
	}
	writer, err := store.GetStorer(dataRetriever.ExecutionResultsUnit)
	require.NoError(t, err)
	require.NoError(t, writer.PutInEpoch(headerHash, encode(result), epoch))
	ordinaryUnavailable := errors.New("ordinary execution result decoder unavailable")
	decoder := &marshallerMock.MarshalizerStub{MarshalCalled: mar.Marshal,
		UnmarshalCalled: func(value interface{}, raw []byte) error {
			if _, isResult := value.(*block.ExecutionResult); isResult {
				return ordinaryUnavailable
			}
			return mar.Unmarshal(value, raw)
		}}
	display, err := makeProcessor(store, decoder).GetTransaction(txText, false)
	require.ErrorIs(t, err, ordinaryUnavailable)
	require.Nil(t, display)
	assertDisplay := func() {
		t.Helper()
		display, err := makeProcessor(store, mar).GetTransaction(txText, false)
		require.NoError(t, err)
		require.Equal(t, txText, display.Hash)
		require.Equal(t, "7", display.Value)
		require.Equal(t, epoch, display.Epoch)
		require.Equal(t, round, display.Round)
		require.Equal(t, nonce, display.BlockNonce)
		require.Equal(t, hex.EncodeToString(mbHash), display.MiniBlockHash)
		require.Equal(t, hex.EncodeToString(headerHash), display.BlockHash)
		// The upstream ordinary API label is tested as a display value only.
		require.Equal(t, transaction.TxStatusSuccess, display.Status)
	}
	assertDisplay()
	require.NoError(t, store.CloseAll())
	store = nil
	store, history = qualOrdinaryNativeHistoryStore(t, dir, epoch, shard, mar, hasher, dataRetriever.ExecutionResultsUnit)
	assertDisplay()
}
