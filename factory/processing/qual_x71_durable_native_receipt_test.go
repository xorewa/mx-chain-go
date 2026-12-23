package processing

import (
	"bytes"
	"errors"
	"math/big"
	"testing"

	"github.com/multiversx/mx-chain-core-go/data"
	"github.com/multiversx/mx-chain-core-go/data/receipt"
	"github.com/multiversx/mx-chain-core-go/data/transaction"
	"github.com/multiversx/mx-chain-core-go/hashing/blake2b"
	"github.com/multiversx/mx-chain-core-go/marshal"
	"github.com/multiversx/mx-chain-go/dataRetriever"
	"github.com/multiversx/mx-chain-go/process/drwa"
	"github.com/multiversx/mx-chain-go/testscommon"
	storageMock "github.com/multiversx/mx-chain-go/testscommon/storage"
	"github.com/multiversx/mx-chain-go/vm"
	"github.com/stretchr/testify/require"
)

type x71ReceiptForwardFunc func([]data.TransactionHandler, []byte) error

func (f x71ReceiptForwardFunc) IsInterfaceNil() bool { return f == nil }
func (f x71ReceiptForwardFunc) AddIntermediateTransactions(txs []data.TransactionHandler, key []byte) error {
	return f(txs, key)
}

func TestQualX71OptionalNativeReceiptMustPersistBeforePublication(t *testing.T) {
	h, m := blake2b.NewBlake2b(), &marshal.GogoProtoMarshalizer{}
	entry := &receipt.Receipt{Value: big.NewInt(0), SndAddr: bytes.Repeat([]byte{1}, 32), TxHash: h.Compute("original"), Data: []byte("protected receipt")}
	raw, err := m.Marshal(entry)
	require.NoError(t, err)
	fault := errors.New("durable receipt store unavailable")
	var storeErr error = fault
	stored, forwarded := 0, 0
	store := &storageMock.ChainStorerStub{PutCalled: func(unit dataRetriever.UnitType, key, value []byte) error {
		require.Equal(t, dataRetriever.ReceiptsUnit, unit)
		require.Equal(t, h.Compute(string(raw)), key)
		require.Equal(t, raw, value)
		stored++
		return storeErr
	}}
	f := &nativeReceiptDurableForwarder{store: store, codec: m, hasher: h,
		forward: x71ReceiptForwardFunc(func(txs []data.TransactionHandler, key []byte) error {
			forwarded++
			require.Equal(t, []data.TransactionHandler{entry}, txs)
			require.Equal(t, entry.TxHash, key)
			return nil
		})}
	require.False(t, f.IsInterfaceNil())
	writeErr := f.AddIntermediateTransactions([]data.TransactionHandler{entry}, entry.TxHash)
	require.ErrorIs(t, writeErr, fault)
	require.Equal(t, vm.DRWANodeLocal, vm.ClassOfDRWAError(writeErr))
	require.Equal(t, 1, stored)
	require.Zero(t, forwarded, "a failed durable write cannot publish a receipt")
	storeErr = nil
	require.NoError(t, f.AddIntermediateTransactions([]data.TransactionHandler{entry}, entry.TxHash))
	require.Equal(t, 2, stored)
	require.Equal(t, 1, forwarded)
	require.Error(t, f.AddIntermediateTransactions(nil, entry.TxHash))
	var absent *nativeReceiptDurableForwarder
	require.True(t, absent.IsInterfaceNil())
	require.Error(t, absent.AddIntermediateTransactions([]data.TransactionHandler{entry}, entry.TxHash))
	require.Error(t, f.AddIntermediateTransactions([]data.TransactionHandler{nil}, entry.TxHash))
	require.Error(t, f.AddIntermediateTransactions([]data.TransactionHandler{&transaction.Transaction{}}, entry.TxHash))
	require.Error(t, f.AddIntermediateTransactions([]data.TransactionHandler{entry}, h.Compute("wrong original")))
	shortHash := *entry
	shortHash.TxHash = []byte{1}
	require.Error(t, f.AddIntermediateTransactions([]data.TransactionHandler{&shortHash}, shortHash.TxHash))
	wrongValue := *entry
	wrongValue.Value = big.NewInt(1)
	require.Error(t, f.AddIntermediateTransactions([]data.TransactionHandler{&wrongValue}, entry.TxHash))
	invalidCodec := *f
	invalidCodec.codec = &testscommon.MarshallerStub{MarshalCalled: func(interface{}) ([]byte, error) { return nil, fault }}
	require.Error(t, invalidCodec.AddIntermediateTransactions([]data.TransactionHandler{entry}, entry.TxHash))
	require.Equal(t, 2, stored)
	require.Equal(t, 1, forwarded)
	emptyCodec := *f
	emptyCodec.codec = &testscommon.MarshallerStub{MarshalCalled: func(interface{}) ([]byte, error) { return []byte{}, nil }}
	emptyErr := emptyCodec.AddIntermediateTransactions([]data.TransactionHandler{entry}, entry.TxHash)
	require.ErrorIs(t, emptyErr, drwa.ErrSourceReceiptInvalid)
	require.Equal(t, vm.DRWADeterministic, vm.ClassOfDRWAError(emptyErr))
	require.Equal(t, 2, stored, "an empty receipt encoding cannot write a payload")
	require.Equal(t, 1, forwarded, "an empty receipt encoding cannot publish a receipt")
}
