package preprocess

import (
	"bytes"
	"math/big"
	"testing"

	"github.com/multiversx/mx-chain-core-go/data"
	"github.com/multiversx/mx-chain-core-go/data/block"
	"github.com/multiversx/mx-chain-core-go/data/transaction"
	"github.com/multiversx/mx-chain-go/process"
	"github.com/multiversx/mx-chain-go/storage"
	"github.com/multiversx/mx-chain-go/testscommon"
	"github.com/multiversx/mx-chain-go/testscommon/cache"
	vmcommon "github.com/multiversx/mx-chain-vm-common-go"
	"github.com/stretchr/testify/require"
)

// This observer qualifies only the native preprocessor's gas handoff, not
// a holder value effect, proof, resource price or recipient admission.
type qualF4ReservationObserver struct {
	testscommon.TxProcessorMock
	observe func(*transaction.Transaction, []byte, uint32, uint32, uint64)
}

func (o *qualF4ReservationObserver) ProcessTransactionWithNativeDestinationReservation(tx *transaction.Transaction,
	hash []byte, source, destination uint32, gas uint64) (vmcommon.ReturnCode, error) {
	o.observe(tx, hash, source, destination, gas)
	return vmcommon.Ok, nil
}

func TestQualF4NativeDestinationReservationFromActualMiniBlockCalculation(t *testing.T) {
	args := createDefaultTransactionsProcessorArgs()
	args.ShardCoordinator = createAddressShardCoordinator()
	fee := feeHandlerMock()
	fee.ComputeGasLimitCalled = func(data.TransactionWithFeeHandler) uint64 { return 50000 }
	args.EconomicsFee = fee
	args.TxTypeHandler = &testscommon.TxTypeHandlerMock{
		ComputeTransactionTypeCalled: func(data.TransactionHandler) (process.TransactionType, process.TransactionType, bool) {
			return process.BuiltInFunctionCall, process.BuiltInFunctionCall, false
		},
	}
	actualGas, err := NewGasComputation(fee, args.TxTypeHandler, args.EnableEpochsHandler)
	require.NoError(t, err)
	args.GasHandler = actualGas
	original := &transaction.Transaction{Nonce: 7, Value: big.NewInt(0), SndAddr: bytes.Repeat([]byte{1}, 32),
		RcvAddr: append([]byte{0}, bytes.Repeat([]byte{2}, 31)...), GasLimit: 60000, GasPrice: 1}
	hash := []byte("native-incoming-original")
	args.DataPool = &testscommon.ShardedDataStub{
		ShardDataStoreCalled: func(string) storage.Cacher {
			return &cache.CacherStub{PeekCalled: func(key []byte) (interface{}, bool) {
				return original, bytes.Equal(hash, key)
			}}
		},
	}
	var calls int
	observer := &qualF4ReservationObserver{observe: func(tx *transaction.Transaction, h []byte, source, destination uint32, gas uint64) {
		calls++
		require.Same(t, original, tx)
		require.Equal(t, hash, h)
		require.Equal(t, uint32(1), source)
		require.Zero(t, destination)
		require.Equal(t, original.GasLimit, gas)
		// ProcessMiniBlock books this native reservation AFTER the native
		// execution. A map read inside the original is not a substitute.
		require.Zero(t, actualGas.GasProvided(hash))
	}}
	observer.ProcessTransactionCalled = func(*transaction.Transaction) (vmcommon.ReturnCode, error) {
		t.Fatal("existing incoming execution did not receive its reservation")
		return vmcommon.ExecutionFailed, nil
	}
	args.TxProcessor = observer
	pre, err := NewTransactionPreprocessor(args)
	require.NoError(t, err)
	info := &testscommon.PreProcessorExecutionInfoHandlerMock{}
	_, index, _, err := pre.ProcessMiniBlock(&block.MiniBlock{SenderShardID: 1, ReceiverShardID: 0,
		Type: block.TxBlock, TxHashes: [][]byte{hash}}, haveTimeTrue, haveAdditionalTimeFalse,
		false, false, -1, info, process.GasProcessingPolicy{})
	require.NoError(t, err)
	require.Zero(t, index)
	require.Equal(t, 1, calls)
	require.Equal(t, original.GasLimit, actualGas.GasProvided(hash))
}
