package transactionAPI

import (
	"bytes"
	"math/big"
	"testing"

	"github.com/multiversx/mx-chain-core-go/data/rewardTx"
	"github.com/multiversx/mx-chain-core-go/data/smartContractResult"
	"github.com/multiversx/mx-chain-core-go/data/transaction"
	"github.com/multiversx/mx-chain-core-go/hashing/blake2b"
	"github.com/multiversx/mx-chain-core-go/marshal"
	"github.com/multiversx/mx-chain-go/dataRetriever"
	"github.com/stretchr/testify/require"
)

// An ordinary native read owner may retain the epoch stores independently.
// The existing reader reports absence of each omitted store without selecting
// an unrelated record; after the genuine units become available, kind and
// exact native bytes are unchanged. No transaction is executed or submitted.
func TestQualF3SP218OrdinaryEpochStoreAvailability(t *testing.T) {
	const epoch = uint32(7)
	mar, hasher := &marshal.GogoProtoMarshalizer{}, blake2b.NewBlake2b()
	sender, receiver := bytes.Repeat([]byte{0x31}, 32), bytes.Repeat([]byte{0x32}, 32)
	normal := &transaction.Transaction{Nonce: 1, Value: big.NewInt(7), SndAddr: sender, RcvAddr: receiver}
	records := []struct {
		unit      dataRetriever.UnitType
		kind      transaction.TxType
		value     interface{}
		raw, hash []byte
	}{
		{unit: dataRetriever.TransactionUnit, kind: transaction.TxTypeNormal, value: normal},
		{unit: dataRetriever.RewardTransactionUnit, kind: transaction.TxTypeReward, value: &rewardTx.RewardTx{Epoch: epoch, Value: big.NewInt(12), RcvAddr: receiver}},
		{unit: dataRetriever.UnsignedTransactionUnit, kind: transaction.TxTypeUnsigned, value: &smartContractResult.SmartContractResult{Nonce: 2, Value: big.NewInt(8), SndAddr: sender, RcvAddr: receiver}},
	}
	dir := t.TempDir()
	store := dataRetriever.NewChainStorer()
	t.Cleanup(func() { require.NoError(t, store.CloseAll()) })
	for i := range records {
		item := &records[i]
		var err error
		item.raw, err = mar.Marshal(item.value)
		require.NoError(t, err)
		item.hash = hasher.Compute(string(item.raw))
		native := qualNativeResultSourceStorer(t, dir, item.unit, epoch)
		store.AddStorer(item.unit, native)
		require.NoError(t, native.PutInEpoch(item.hash, item.raw, epoch))
	}
	partial := dataRetriever.NewChainStorer()
	args := createMockArgAPITransactionProcessor()
	args.StorageService, args.Marshalizer = partial, mar
	proc, err := NewAPITransactionProcessor(args)
	require.NoError(t, err)
	for _, item := range records {
		raw, kind, found := proc.getTxBytesFromStorageByEpoch(item.hash, epoch)
		require.False(t, found)
		require.Nil(t, raw)
		require.Equal(t, transaction.TxTypeInvalid, kind)
		native, err := store.GetStorer(item.unit)
		require.NoError(t, err)
		partial.AddStorer(item.unit, native)
		raw, kind, found = proc.getTxBytesFromStorageByEpoch(item.hash, epoch)
		require.True(t, found)
		require.Equal(t, item.kind, kind)
		require.Equal(t, item.raw, raw)
	}

	// Native invalid-labelled historical data uses the original ordinary
	// transaction record kind; presentation never upgrades it to execution.
	decoded := &transaction.Transaction{}
	require.NoError(t, mar.Unmarshal(decoded, records[0].raw))
	view := proc.castObjToTransaction(decoded, transaction.TxTypeInvalid)
	require.Equal(t, string(transaction.TxTypeInvalid), view.Type)
	require.Equal(t, normal.Nonce, view.Nonce)
	require.Equal(t, "7", view.Value)
}
