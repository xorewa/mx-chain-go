package txcache

import (
	"bytes"
	"math/big"
	"testing"
	"unsafe"

	"github.com/multiversx/mx-chain-core-go/data/transaction"
	"github.com/stretchr/testify/require"
)

// Compare the ordinary in-memory footprint on both pinned implementations.
// Allocation observations are descriptive: they do not choose a performance limit.
func TestQualFresh10SP223OrdinaryCacheFootprint(t *testing.T) {
	cache := newUnconstrainedCacheToTest(createMockTxBoundsConfig())
	entry := &WrappedTransaction{
		Tx: &transaction.Transaction{
			Nonce: 1, Value: big.NewInt(1),
			SndAddr: bytes.Repeat([]byte{0x31}, 32), RcvAddr: bytes.Repeat([]byte{0x32}, 32),
			GasPrice: oneBillion, GasLimit: 50000, Version: 1,
		},
		TxHash: bytes.Repeat([]byte{0x62}, 32),
		Size:   100,
	}
	// Observe ordinary insertion, read and removal; keep the same valid
	// transaction and cache instance throughout the allocation sample.
	cycle := func() {
		_, added := cache.AddTx(entry)
		if !added {
			t.Fatal("ordinary transaction was not added")
		}
		got, found := cache.GetByTxHash(entry.TxHash)
		if !found || got != entry {
			t.Fatal("ordinary transaction identity changed")
		}
		if !cache.RemoveTxByHash(entry.TxHash) {
			t.Fatal("ordinary transaction was not removed")
		}
	}
	cycle()
	require.Zero(t, cache.Len())
	require.Zero(t, cache.NumBytes())
	allocs := testing.AllocsPerRun(50, cycle)
	require.Zero(t, cache.Len())
	require.Zero(t, cache.NumBytes())
	t.Logf("SP223_ORDINARY_FOOTPRINT wrapped=%d cache=%d crossCache=%d hashMap=%d allocationsPerCycle=%.2f",
		unsafe.Sizeof(WrappedTransaction{}), unsafe.Sizeof(TxCache{}), unsafe.Sizeof(CrossTxCache{}), unsafe.Sizeof(txByHashMap{}), allocs)
}

// The receiving-shard cache has a different storage implementation from the
// sender cache. Compare its ordinary allocation cycle separately on both pins.
func TestQualFresh10SP223OrdinaryCrossCacheFootprint(t *testing.T) {
	cache := newCrossTxCacheToTest(1, 16, 4096)
	entry := &WrappedTransaction{
		Tx: &transaction.Transaction{
			Nonce: 1, Value: big.NewInt(1),
			SndAddr: bytes.Repeat([]byte{0x31}, 32), RcvAddr: bytes.Repeat([]byte{0x32}, 32),
			GasPrice: oneBillion, GasLimit: 50000, Version: 1,
		},
		TxHash: bytes.Repeat([]byte{0x63}, 32),
		Size:   100,
	}
	cycle := func() {
		_, added := cache.AddTx(entry)
		require.True(t, added)
		got, found := cache.GetByTxHash(entry.TxHash)
		require.True(t, found)
		require.Same(t, entry, got)
		require.Equal(t, int(entry.Size), cache.NumBytes())
		require.True(t, cache.RemoveTxByHash(entry.TxHash))
		require.Zero(t, cache.Len())
		require.Zero(t, cache.NumBytes())
		_, found = cache.GetByTxHash(entry.TxHash)
		require.False(t, found)
	}
	cycle()
	allocs := testing.AllocsPerRun(50, cycle)
	t.Logf("SP223_ORDINARY_CROSS_FOOTPRINT allocationsPerCycle=%.2f", allocs)
}
