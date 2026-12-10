package txcache

import (
	"bytes"
	"encoding/hex"
	"encoding/json"
	"math/big"
	"sort"
	"testing"

	"github.com/multiversx/mx-chain-core-go/data/transaction"
	"github.com/multiversx/mx-chain-core-go/hashing/blake2b"
	"github.com/multiversx/mx-chain-core-go/marshal"
	"github.com/stretchr/testify/require"
)

// Pinned upstream comparison, Plan L538 and Part A L11041 / SP2-23 O5.
// This root is also executed unchanged at 5123176d1f. It uses only the
// ordinary cache API and does not create a native receipt or regulated work.
func TestQualR38SP223OrdinaryCacheUpstreamObservation(t *testing.T) {
	type ordinaryCache interface {
		AddTx(*WrappedTransaction) (bool, bool)
		GetByTxHash([]byte) (*WrappedTransaction, bool)
		ForEachTransaction(ForEachTransaction)
		GetTransactionsPoolForSender(string) []*WrappedTransaction
		RemoveTxByHash([]byte) bool
		Clear()
		Len() int
		NumBytes() int
	}
	type record struct {
		Hash, Wire string
		Size       int64
	}
	type observation struct {
		Phase   string
		Count   int
		Bytes   int
		Entries []record
		Sender  []record
	}
	mar := &marshal.GogoProtoMarshalizer{}
	hasher := blake2b.NewBlake2b()
	sender := bytes.Repeat([]byte{0x31}, 32)
	for _, tc := range []struct {
		name     string
		newCache func() ordinaryCache
	}{
		{"sender", func() ordinaryCache { return newUnconstrainedCacheToTest(createMockTxBoundsConfig()) }},
		{"destination", func() ordinaryCache { return newCrossTxCacheToTest(1, 16, 4096) }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			cache := tc.newCache()
			makeEntry := func(nonce uint64) *WrappedTransaction {
				tx := &transaction.Transaction{Nonce: nonce, Value: big.NewInt(int64(nonce + 1)),
					SndAddr: bytes.Clone(sender), RcvAddr: bytes.Repeat([]byte{0x32}, 32),
					GasLimit: 50000, GasPrice: oneBillion, Version: 1}
				wire, err := mar.Marshal(tx)
				require.NoError(t, err)
				return &WrappedTransaction{Tx: tx, TxHash: hasher.Compute(string(wire)), Size: int64(len(wire))}
			}
			encode := func(w *WrappedTransaction) record {
				t.Helper()
				wire, err := mar.Marshal(w.Tx)
				require.NoError(t, err)
				require.Equal(t, w.TxHash, hasher.Compute(string(wire)))
				return record{hex.EncodeToString(w.TxHash), hex.EncodeToString(wire), w.Size}
			}
			observe := func(phase string, expectedBytes int, expected ...*WrappedTransaction) {
				t.Helper()
				want := make(map[string]record, len(expected))
				for _, w := range expected {
					want[string(w.TxHash)] = encode(w)
					got, found := cache.GetByTxHash(w.TxHash)
					require.True(t, found)
					require.Equal(t, encode(w), encode(got))
				}
				require.Equal(t, len(expected), cache.Len())
				require.Equal(t, expectedBytes, cache.NumBytes())
				observed := observation{Phase: phase, Count: cache.Len(), Bytes: cache.NumBytes(), Entries: []record{}, Sender: []record{}}
				seen := make(map[string]record)
				cache.ForEachTransaction(func(key []byte, w *WrappedTransaction) {
					require.NotContains(t, seen, string(key))
					require.Equal(t, key, w.TxHash)
					seen[string(key)] = encode(w)
					observed.Entries = append(observed.Entries, encode(w))
				})
				require.Equal(t, want, seen)
				sort.Slice(observed.Entries, func(i, j int) bool { return observed.Entries[i].Hash < observed.Entries[j].Hash })
				pool := cache.GetTransactionsPoolForSender(string(sender))
				if tc.name == "sender" {
					require.Len(t, pool, len(expected))
					ordered := append([]*WrappedTransaction{}, expected...)
					sort.Slice(ordered, func(i, j int) bool { return ordered[i].Tx.GetNonce() < ordered[j].Tx.GetNonce() })
					for i, w := range pool {
						require.Equal(t, encode(ordered[i]), encode(w))
						observed.Sender = append(observed.Sender, encode(w))
					}
				} else {
					require.Empty(t, pool)
				}
				wire, err := json.Marshal(observed)
				require.NoError(t, err)
				t.Logf("SP223_ORDINARY_CACHE %s %s", tc.name, wire)
			}
			first, later := makeEntry(1), makeEntry(2)
			observe("initial", 0)
			_, added := cache.AddTx(later)
			require.True(t, added)
			_, added = cache.AddTx(first)
			require.True(t, added)
			observe("two-entries-reverse-insertion", int(first.Size+later.Size), first, later)
			require.True(t, cache.RemoveTxByHash(first.TxHash))
			_, found := cache.GetByTxHash(first.TxHash)
			require.False(t, found)
			observe("removed", int(later.Size), later)
			_, added = cache.AddTx(first)
			require.True(t, added)
			observe("inserted-again", int(first.Size+later.Size), first, later)
			cache.Clear()
			// Pinned upstream TxCache.Clear clears entries and count,
			// but leaves the approximate byte counter unchanged
			// (5123176d1f txcache/txByHashMap.go:110-113).
			retainedBytes := 0
			if tc.name == "sender" {
				retainedBytes = int(first.Size + later.Size)
			}
			observe("cleared", retainedBytes)
			for _, w := range []*WrappedTransaction{first, later} {
				_, found = cache.GetByTxHash(w.TxHash)
				require.False(t, found)
			}
		})
	}
}
