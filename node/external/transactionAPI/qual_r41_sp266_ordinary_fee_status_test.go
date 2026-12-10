package transactionAPI

import (
	"bytes"
	"encoding/hex"
	"encoding/json"
	"math/big"
	"testing"
	"time"

	"github.com/multiversx/mx-chain-core-go/core"
	"github.com/multiversx/mx-chain-core-go/data"
	"github.com/multiversx/mx-chain-core-go/data/block"
	"github.com/multiversx/mx-chain-core-go/data/smartContractResult"
	"github.com/multiversx/mx-chain-core-go/data/transaction"
	"github.com/multiversx/mx-chain-core-go/hashing/blake2b"
	"github.com/multiversx/mx-chain-core-go/marshal"
	"github.com/multiversx/mx-chain-go/api/shared"
	"github.com/multiversx/mx-chain-go/common"
	"github.com/multiversx/mx-chain-go/dataRetriever"
	"github.com/multiversx/mx-chain-go/node/external/timemachine/fee"
	"github.com/multiversx/mx-chain-go/testscommon"
	"github.com/multiversx/mx-chain-go/testscommon/enableEpochsHandlerMock"
	"github.com/stretchr/testify/require"
)

// Ordinary synthetic retained records, not provider billing, settlement,
// execution or canonical evidence. Exercise native history, storage and fee
// computation through the public read owner with and without optional results.
func TestQualR41SP266OrdinaryFeeStatusObservation(t *testing.T) {
	const epoch, shard = uint32(9), uint32(1)
	mar, hasher := &marshal.GogoProtoMarshalizer{}, blake2b.NewBlake2b()
	encode := func(value interface{}) []byte {
		t.Helper()
		raw, err := mar.Marshal(value)
		require.NoError(t, err)
		return raw
	}
	sender, receiver := bytes.Repeat([]byte{0x31}, 32), bytes.Repeat([]byte{0x33}, 32)
	record := &transaction.Transaction{Nonce: 17, SndAddr: sender, RcvAddr: receiver,
		Value: big.NewInt(7), GasLimit: 80_000, GasPrice: 1_000_000_000}
	raw := encode(record)
	hash := hasher.Compute(string(raw))
	hashText := hex.EncodeToString(hash)
	result := &smartContractResult.SmartContractResult{
		SndAddr: receiver, RcvAddr: sender, Value: big.NewInt(10_000_000_000_000),
		OriginalTxHash: hash, PrevTxHash: hash, Data: []byte("@6f6b"),
	}
	resultRaw := encode(result)
	resultHash := hasher.Compute(string(resultRaw))
	store, history := qualOrdinaryNativeHistoryStore(t, t.TempDir(), epoch, shard, mar, hasher)
	t.Cleanup(func() { require.NoError(t, store.CloseAll()) })
	args := createMockArgAPITransactionProcessor()
	args.Marshalizer, args.StorageService, args.HistoryRepository = mar, store, history
	args.AddressPubKeyConverter = pubKeyConverter
	args.ShardCoordinator = &testscommon.ShardsCoordinatorMock{NoShards: 2, CurrentShard: shard}
	flags := &enableEpochsHandlerMock.EnableEpochsHandlerStub{
		IsFlagEnabledInEpochCalled: func(flag core.EnableEpochFlag, _ uint32) bool {
			return flag == common.PenalizedTooMuchGasFlag
		},
	}
	args.EnableEpochsHandler = flags
	calculator, err := fee.NewFeeComputer(createEconomicsData(flags))
	require.NoError(t, err)
	args.FeeComputer = calculator
	proc, err := NewAPITransactionProcessor(args)
	require.NoError(t, err)

	assertUnknown := func(view *transaction.ApiTransactionResult) {
		t.Helper()
		require.Equal(t, hashText, view.Hash)
		subject, err := shared.ObservationSubjectFromPublicTransaction(view)
		require.NoError(t, err)
		presentation, err := shared.AssembleObservationPresentationV1(func() (*time.Time, error) { return nil, nil }, shared.ObservationUnknown, subject, nil)
		require.NoError(t, err)
		wire, err := json.Marshal(presentation)
		require.NoError(t, err)
		decoded, err := shared.DecodeObservationPresentationEnvelope(wire)
		require.NoError(t, err)
		require.Equal(t, shared.ObservationUnknown, decoded.Availability)
		require.Nil(t, decoded.Observations)
		require.Nil(t, decoded.ReportedAtMs)
	}
	assertFee := func(view *transaction.ApiTransactionResult, status transaction.TxStatus, used uint64, cost string) {
		t.Helper()
		require.Equal(t, status, view.Status)
		require.Equal(t, "80000000000000", view.InitiallyPaidFee)
		require.Equal(t, used, view.GasUsed)
		require.Equal(t, cost, view.Fee)
		assertUnknown(view)
	}
	view, err := proc.GetTransaction(hashText, true)
	require.Error(t, err)
	require.Nil(t, view)
	args.DataPool.Transactions().AddData(hash, record, len(raw), "1")
	view, err = proc.GetTransaction(hashText, true)
	require.NoError(t, err)
	assertFee(view, transaction.TxStatusPending, 50_000, "50000000000000")
	require.Empty(t, view.BlockHash)

	txStore, err := store.GetStorer(dataRetriever.TransactionUnit)
	require.NoError(t, err)
	require.NoError(t, txStore.PutInEpoch(hash, raw, epoch))
	header := &block.Header{Epoch: epoch, ShardID: shard, Round: 100, Nonce: 25}
	headerHash := hasher.Compute(string(encode(header)))
	body := &block.Body{MiniBlocks: []*block.MiniBlock{
		{Type: block.TxBlock, SenderShardID: shard, ReceiverShardID: shard, TxHashes: [][]byte{hash}},
		{Type: block.SmartContractResultBlock, SenderShardID: shard, ReceiverShardID: shard, TxHashes: [][]byte{resultHash}},
	}}
	require.NoError(t, history.RecordBlock(headerHash, header, body, map[string]data.TransactionHandler{string(resultHash): result}, nil, nil, nil))

	plain, err := proc.GetTransaction(hashText, false)
	require.NoError(t, err)
	require.Equal(t, transaction.TxStatusSuccess, plain.Status)
	require.Equal(t, hex.EncodeToString(headerHash), plain.BlockHash)
	require.Empty(t, plain.SmartContractResults)
	assertUnknown(plain)

	// Indexed optional results are not yet readable: the existing public
	// fallback returns the ordinary pool view without a historical identity.
	fallback, err := proc.GetTransaction(hashText, true)
	require.NoError(t, err)
	assertFee(fallback, transaction.TxStatusPending, 50_000, "50000000000000")
	require.Empty(t, fallback.BlockHash)
	require.Empty(t, fallback.SmartContractResults)

	scrStore, err := store.GetStorer(dataRetriever.UnsignedTransactionUnit)
	require.NoError(t, err)
	require.NoError(t, scrStore.PutInEpoch(resultHash, resultRaw, epoch))
	full, err := proc.GetTransaction(hashText, true)
	require.NoError(t, err)
	assertFee(full, transaction.TxStatusSuccess, 70_000, "70000000000000")
	require.Equal(t, plain.BlockHash, full.BlockHash)
	require.Len(t, full.SmartContractResults, 1)
	require.Equal(t, hex.EncodeToString(resultHash), full.SmartContractResults[0].Hash)
	require.Equal(t, result.Value, full.SmartContractResults[0].Value)
	require.True(t, full.SmartContractResults[0].IsRefund)
	retained, err := scrStore.GetFromEpoch(resultHash, epoch)
	require.NoError(t, err)
	require.Equal(t, resultRaw, retained)
}
