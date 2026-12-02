package preprocess

import (
	"errors"
	"math/big"
	"testing"

	"github.com/multiversx/mx-chain-core-go/data/block"
	"github.com/multiversx/mx-chain-core-go/data/transaction"
	"github.com/multiversx/mx-chain-core-go/hashing/blake2b"
	"github.com/multiversx/mx-chain-core-go/marshal"
	"github.com/stretchr/testify/require"

	"github.com/multiversx/mx-chain-go/dataRetriever"
	"github.com/multiversx/mx-chain-go/process"
	"github.com/multiversx/mx-chain-go/testscommon/marshallerMock"
	storageMock "github.com/multiversx/mx-chain-go/testscommon/storage"
)

func TestStandardTokenPreprocessSaveBlockTransactions(t *testing.T) {
	m := &marshal.GogoProtoMarshalizer{}
	first := &transaction.Transaction{Nonce: 8, Value: big.NewInt(0), GasLimit: 80000, Data: []byte("ESDTTransfer@544f4b2d616263646566@07")}
	second := &transaction.Transaction{Nonce: 9, Value: big.NewInt(42), GasLimit: 50000}
	notInBody := &transaction.Transaction{Nonce: 10, Value: big.NewInt(50)}
	for _, tc := range []struct {
		name        string
		marshalFail bool
		storeFail   bool
	}{
		{"persist both ordinary transactions", false, false},
		{"encoding failure preserves other transaction", true, false},
		{"storage failure preserves other transaction", false, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			persisted := map[string][]byte{}
			attempted := []string{}
			args := createDefaultTransactionsProcessorArgs()
			args.Marshalizer = &marshallerMock.MarshalizerStub{MarshalCalled: func(obj interface{}) ([]byte, error) {
				if tc.marshalFail && obj == first {
					return nil, errors.New("serialization unavailable")
				}
				return m.Marshal(obj)
			}}
			args.Store = &storageMock.ChainStorerStub{PutCalled: func(unit dataRetriever.UnitType, key, raw []byte) error {
				require.Equal(t, dataRetriever.TransactionUnit, unit)
				attempted = append(attempted, string(key))
				if tc.storeFail && string(key) == "first" {
					return errors.New("storage unavailable")
				}
				persisted[string(key)] = append([]byte(nil), raw...)
				return nil
			}}
			p, err := NewTransactionPreprocessor(args)
			require.NoError(t, err)
			p.txsForCurrBlock.AddTransaction([]byte("first"), first, 0, 1)
			p.txsForCurrBlock.AddTransaction([]byte("second"), second, 0, 1)
			p.txsForCurrBlock.AddTransaction([]byte("unused"), notInBody, 0, 1)
			require.ErrorIs(t, p.SaveTxsToStorage(nil), process.ErrNilBlockBody)
			require.Empty(t, persisted)
			body := &block.Body{MiniBlocks: []*block.MiniBlock{
				{Type: block.TxBlock, SenderShardID: 0, ReceiverShardID: 1, TxHashes: [][]byte{[]byte("first"), []byte("missing"), []byte("second")}},
				{Type: block.RewardsBlock, SenderShardID: 0, ReceiverShardID: 1, TxHashes: [][]byte{[]byte("unused")}},
			}}
			require.NoError(t, p.SaveTxsToStorage(body))
			require.NotContains(t, persisted, "missing")
			require.NotContains(t, persisted, "unused")
			var storedSecond transaction.Transaction
			require.NoError(t, m.Unmarshal(&storedSecond, persisted["second"]))
			require.Equal(t, second, &storedSecond)
			if tc.marshalFail || tc.storeFail {
				require.NotContains(t, persisted, "first")
				require.Len(t, persisted, 1)
			} else {
				var storedFirst transaction.Transaction
				require.NoError(t, m.Unmarshal(&storedFirst, persisted["first"]))
				require.Equal(t, first, &storedFirst)
				require.Len(t, persisted, 2)
			}
			if tc.marshalFail {
				require.Equal(t, []string{"second"}, attempted)
			} else {
				require.Equal(t, []string{"first", "second"}, attempted)
			}
		})
	}
}

func TestStandardTokenPreprocessMiniblockBodyEquality(t *testing.T) {
	args := createDefaultTransactionsProcessorArgs()
	args.Marshalizer = &marshal.GogoProtoMarshalizer{}
	args.Hasher = blake2b.NewBlake2b()
	p, err := NewTransactionPreprocessor(args)
	require.NoError(t, err)
	one := &block.MiniBlock{Type: block.TxBlock, SenderShardID: 0, ReceiverShardID: 1, TxHashes: [][]byte{[]byte("ordinary1")}}
	two := &block.MiniBlock{Type: block.TxBlock, SenderShardID: 0, ReceiverShardID: 2, TxHashes: [][]byte{[]byte("ordinary2")}}
	invalid := &block.MiniBlock{Type: block.InvalidBlock, SenderShardID: 0, ReceiverShardID: 0, TxHashes: [][]byte{[]byte("refused")}}
	expected := block.MiniBlockSlice{one, two}
	require.NoError(t, p.checkMiniBlocks(expected, block.MiniBlockSlice{one, invalid, two}))
	require.ErrorIs(t, p.checkMiniBlocks(expected, block.MiniBlockSlice{two, one}), process.ErrBlockBodyHashMismatch)
	require.ErrorIs(t, p.checkMiniBlocks(expected, block.MiniBlockSlice{one}), process.ErrBlockBodyHashMismatch)
	require.Equal(t, block.MiniBlockSlice{one, two}, expected)
}
