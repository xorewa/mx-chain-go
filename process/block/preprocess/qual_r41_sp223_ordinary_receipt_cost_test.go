package preprocess

import (
	"errors"
	"testing"

	"github.com/multiversx/mx-chain-core-go/core"
	"github.com/multiversx/mx-chain-core-go/data/transaction"
	"github.com/multiversx/mx-chain-core-go/marshal"
	vmcommon "github.com/multiversx/mx-chain-vm-common-go"
	"github.com/stretchr/testify/require"

	"github.com/multiversx/mx-chain-go/config"
	"github.com/multiversx/mx-chain-go/dataRetriever"
	"github.com/multiversx/mx-chain-go/dataRetriever/txpool"
	"github.com/multiversx/mx-chain-go/storage/storageunit"
	"github.com/multiversx/mx-chain-go/testscommon/txcachemocks/mempool"
)

func r41OrdinaryReceiptPool(t testing.TB) dataRetriever.ShardedDataCacherNotifier {
	t.Helper()
	p, err := txpool.NewShardedTxPool(txpool.ArgShardedTxPool{
		Config:       storageunit.CacheConfig{Capacity: 100, SizePerSender: 10, SizeInBytes: 409600, SizeInBytesPerSender: 40960, Shards: 1},
		TxGasHandler: mempool.NewTxGasHandlerMock(), Marshalizer: &marshal.GogoProtoMarshalizer{},
		NumberOfShards: 4, SelfShardID: core.MetachainShardId,
		TxCacheBoundsConfig: config.TxCacheBoundsConfig{MaxNumBytesPerSenderUpperBound: 33554432, MaxTrackedBlocks: 100},
	})
	require.NoError(t, err)
	require.False(t, p.NativeValidationReceiptEnabled())
	return p
}

func TestQualR41SP223OrdinaryReceiptLookupCostContract(t *testing.T) {
	pool := r41OrdinaryReceiptPool(t)
	sentinel := errors.New("ordinary result sentinel")
	legacy := &qualD20LegacyProcessor{failure: sentinel}
	enhanced := &qualD20NativeProcessor{qualD20LegacyProcessor: legacy}
	txs := &transactions{txPool: pool, txProcessor: enhanced}
	tx := &transaction.Transaction{RcvAddr: core.ESDTSCAddress, Data: []byte("ordinary")}
	code, err := txs.processNativeTransaction([]byte("ordinary hash"), tx, 0, core.MetachainShardId)
	require.Equal(t, vmcommon.UserError, code)
	require.ErrorIs(t, err, sentinel)
	require.Equal(t, 1, legacy.ordinary)
	require.Zero(t, enhanced.calls)
}

// Measures the current disabled-source dispatch overhead, including the real
// pool's read lock. The reference is the same fixture's direct native call;
// not a whole-node throughput measurement or an approved pricing value.
func BenchmarkQualR41SP223OrdinaryReceiptLookupCost(b *testing.B) {
	pool := r41OrdinaryReceiptPool(b)
	tx := &transaction.Transaction{RcvAddr: core.ESDTSCAddress, Data: []byte("ordinary")}
	hash := []byte("ordinary hash")
	for _, mode := range []string{"direct_native", "preprocessor_disabled_pool"} {
		b.Run(mode, func(b *testing.B) {
			sentinel := errors.New("ordinary result sentinel")
			legacy := &qualD20LegacyProcessor{failure: sentinel}
			enhanced := &qualD20NativeProcessor{qualD20LegacyProcessor: legacy}
			txs := &transactions{txPool: pool, txProcessor: enhanced}
			var code vmcommon.ReturnCode
			var err error
			b.ReportAllocs()
			b.ResetTimer()
			for i := 0; i < b.N; i++ {
				if mode == "direct_native" {
					code, err = legacy.ProcessTransaction(tx)
				} else {
					code, err = txs.processNativeTransaction(hash, tx, 0, core.MetachainShardId)
				}
			}
			b.StopTimer()
			require.Equal(b, vmcommon.UserError, code)
			require.ErrorIs(b, err, sentinel)
			require.Equal(b, b.N, legacy.ordinary)
			require.Zero(b, enhanced.calls)
		})
	}
}
