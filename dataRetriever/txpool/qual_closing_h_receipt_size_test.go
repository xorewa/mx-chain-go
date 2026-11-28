package txpool

import (
	"math"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/multiversx/mx-chain-go/txcache"
)

// An authentic receipt is kept only when its retained size can be added to
// the transaction's size without leaving the counter's range. With a size the
// caller got wrong (negative) or one at the top of the range, the pool does
// exactly what the ordinary insertion does with that size, and keeps no
// receipt.
func TestQualClosingPoolKeepsNoReceiptForASizeItCannotAccount(t *testing.T) {
	source := qualSP223ReceiptSource(t)
	observed := qualSP223Observe(t, source, "DRWARegisterToken@00@00")
	lookup := func(p *shardedTxPool) (found bool, size int64, metadata interface{}) {
		cache, ok := p.ShardDataStore(observed.route).(interface {
			GetByTxHashWithValidationReceipt([]byte) (*txcache.WrappedTransaction, interface{}, bool)
		})
		require.True(t, ok)
		wrapped, metadata, found := cache.GetByTxHashWithValidationReceipt(observed.hash)
		if found {
			size = wrapped.Size
		}
		return found, size, metadata
	}
	pools := func() (*shardedTxPool, *shardedTxPool) {
		a, err := newTxPoolToTest()
		require.NoError(t, err)
		b, err := newTxPoolToTest()
		require.NoError(t, err)
		with, ordinary := a.(*shardedTxPool), b.(*shardedTxPool)
		t.Cleanup(with.Clear)
		t.Cleanup(ordinary.Clear)
		require.NoError(t, with.ConfigureNativeValidationSource(source))
		return with, ordinary
	}

	// Control: with the real size the receipt is kept and charged.
	with, _ := pools()
	with.AddDataWithNativeValidationReceipt(observed.hash, observed.tx, observed.tx.Size(), observed.route, observed.receipt)
	found, size, metadata := lookup(with)
	require.True(t, found)
	require.Same(t, observed.receipt, metadata)
	require.Greater(t, size, int64(observed.tx.Size()))

	for label, wrong := range map[string]int{
		"a negative size":                        -1,
		"the largest size":                       math.MaxInt,
		"a size that leaves no room for the key": math.MaxInt - int(txcache.ValidationReceiptEntrySize) - int(observed.receipt.RetainedSize()) - 1,
	} {
		with, ordinary := pools()
		with.AddDataWithNativeValidationReceipt(observed.hash, observed.tx, wrong, observed.route, observed.receipt)
		ordinary.AddData(observed.hash, observed.tx, wrong, observed.route)
		wantFound, wantSize, _ := lookup(ordinary)
		found, size, metadata = lookup(with)
		require.Equal(t, wantFound, found, label)
		require.Equal(t, wantSize, size, label)
		require.Nil(t, metadata, label)
		require.Nil(t, with.NativeValidationReceiptFor(observed.hash, observed.route, observed.tx), label)
	}
}
