package txcache

import (
	"bytes"
	"math/big"
	"testing"

	"github.com/multiversx/mx-chain-core-go/data/transaction"
	"github.com/multiversx/mx-chain-core-go/hashing/blake2b"
	"github.com/multiversx/mx-chain-core-go/marshal"
	"github.com/stretchr/testify/require"
)

// Ordinary cache operations have identical serialized inputs and outputs
// whether the optional observation-aware API is used or not. No observation
// or protected receipt is provided.
func TestQualR41SP223OrdinaryReceiptByteIdentity(t *testing.T) {
	type ordinaryCache interface {
		AddTx(*WrappedTransaction) (bool, bool)
		AddTxWithValidationReceipt(*WrappedTransaction, interface{}) (bool, bool)
		GetByTxHash([]byte) (*WrappedTransaction, bool)
		GetByTxHashWithValidationReceipt([]byte) (*WrappedTransaction, interface{}, bool)
		RemoveTxByHash([]byte) bool
		Len() int
		NumBytes() int
	}
	for _, pair := range []struct {
		name     string
		newCache func() ordinaryCache
	}{
		{"sender", func() ordinaryCache { return newUnconstrainedCacheToTest(createMockTxBoundsConfig()) }},
		{"destination", func() ordinaryCache { return newCrossTxCacheToTest(1, 16, 4096) }},
	} {
		t.Run(pair.name, func(t *testing.T) {
			plain, optional := pair.newCache(), pair.newCache()
			mar, hash := &marshal.GogoProtoMarshalizer{}, blake2b.NewBlake2b()
			tx := &transaction.Transaction{
				Nonce: 3, Value: big.NewInt(7), SndAddr: bytes.Repeat([]byte{1}, 32),
				RcvAddr: bytes.Repeat([]byte{2}, 32), GasLimit: 50000, GasPrice: oneBillion,
				Version: 1,
			}
			wire, err := mar.Marshal(tx)
			require.NoError(t, err)
			key := hash.Compute(string(wire))
			newEntry := func() *WrappedTransaction {
				decoded := &transaction.Transaction{}
				require.NoError(t, mar.Unmarshal(decoded, wire))
				return &WrappedTransaction{Tx: decoded, TxHash: bytes.Clone(key), Size: int64(len(wire))}
			}
			for cycle := 0; cycle < 2; cycle++ {
				pOK, pAdded := plain.AddTx(newEntry())
				oOK, oAdded := optional.AddTxWithValidationReceipt(newEntry(), nil)
				require.True(t, pAdded)
				require.Equal(t, pOK, oOK)
				require.Equal(t, pAdded, oAdded)
				require.Equal(t, 1, plain.Len())
				require.Equal(t, plain.Len(), optional.Len())
				require.Equal(t, len(wire), plain.NumBytes())
				require.Equal(t, plain.NumBytes(), optional.NumBytes())

				// Ordinary duplicate insertion must preserve the stored bytes
				// and must not consume another cache slot or size allocation.
				pOK, pAdded = plain.AddTx(newEntry())
				oOK, oAdded = optional.AddTxWithValidationReceipt(newEntry(), nil)
				require.False(t, pAdded)
				require.Equal(t, pOK, oOK)
				require.Equal(t, pAdded, oAdded)
				require.Equal(t, 1, plain.Len())
				require.Equal(t, plain.Len(), optional.Len())
				require.Equal(t, len(wire), plain.NumBytes())
				require.Equal(t, plain.NumBytes(), optional.NumBytes())
				missing := hash.Compute("ordinary unrelated transaction")
				require.False(t, plain.RemoveTxByHash(missing))
				require.False(t, optional.RemoveTxByHash(missing))

				p, found := plain.GetByTxHash(key)
				require.True(t, found)
				o, receipt, found := optional.GetByTxHashWithValidationReceipt(key)
				require.True(t, found)
				require.Nil(t, receipt)
				for _, entry := range []*WrappedTransaction{p, o} {
					got, e := mar.Marshal(entry.Tx)
					require.NoError(t, e)
					require.Equal(t, wire, got)
					require.Equal(t, key, entry.TxHash)
				}
				require.True(t, plain.RemoveTxByHash(key))
				require.True(t, optional.RemoveTxByHash(key))
				require.Zero(t, plain.Len())
				require.Zero(t, optional.Len())
				require.Zero(t, plain.NumBytes())
				require.Zero(t, optional.NumBytes())
				_, found = plain.GetByTxHash(key)
				require.False(t, found)
				_, receipt, found = optional.GetByTxHashWithValidationReceipt(key)
				require.False(t, found)
				require.Nil(t, receipt)
			}
		})
	}
}

// The ordinary value keeps the upstream wrapper representation rather than
// allocating the optional receipt representation per transaction.
func TestQualR41SP223OrdinaryCacheValueDoesNotRetainReceiptWrapper(t *testing.T) {
	for _, nonce := range []uint64{0, 3, 42} {
		entry := &WrappedTransaction{Tx: &transaction.Transaction{
			Nonce: nonce, Value: big.NewInt(1), GasLimit: 50000, GasPrice: oneBillion,
		}}
		value := cachedTransactionValue(entry, nil)
		ordinary, ok := value.(*WrappedTransaction)
		require.True(t, ok)
		require.Same(t, entry, ordinary)
		decoded, receipt, ok := unwrapCachedTransaction(value)
		require.True(t, ok)
		require.Same(t, entry, decoded)
		require.Nil(t, receipt)
	}
}
