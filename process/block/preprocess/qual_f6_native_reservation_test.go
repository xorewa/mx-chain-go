package preprocess

import (
	"bytes"
	"math/big"
	"testing"

	"github.com/multiversx/mx-chain-core-go/core"
	"github.com/multiversx/mx-chain-core-go/data"
	"github.com/multiversx/mx-chain-core-go/data/block"
	"github.com/multiversx/mx-chain-core-go/data/transaction"
	"github.com/multiversx/mx-chain-go/common"
	"github.com/multiversx/mx-chain-go/process"
	"github.com/multiversx/mx-chain-go/storage"
	"github.com/multiversx/mx-chain-go/testscommon"
	"github.com/multiversx/mx-chain-go/testscommon/enableEpochsHandlerMock"
	"github.com/multiversx/mx-chain-go/vm"
	vmcommon "github.com/multiversx/mx-chain-vm-common-go"
	"github.com/stretchr/testify/require"
)

type qualF6ReservationConsumer struct {
	*testscommon.TxProcessorMock
	observe func(*transaction.Transaction, []byte, uint32, uint32, uint64) (vmcommon.ReturnCode, error)
}

func (c *qualF6ReservationConsumer) ProcessTransactionWithNativeDestinationReservation(tx *transaction.Transaction, hash []byte, src, dst uint32, reserved uint64) (vmcommon.ReturnCode, error) {
	return c.observe(tx, hash, src, dst, reserved)
}

// The replay path carries the actual gas accepted by the existing native
// gas tracker after GasProvided recording; F4 separately owns the
// miniblock calculation-before-recording test. The
// observing consumer always refuses: no source proof, resource admission,
// protected effect, fee or application is provided by this fixture.
func TestQualF6NativeDestinationReservationReplayTiming(t *testing.T) {
	args := createDefaultTransactionsProcessorArgs()
	args.ShardCoordinator = createAddressShardCoordinator()
	args.EnableEpochsHandler = enableEpochsHandlerMock.NewEnableEpochsHandlerStub(common.SCDeployFlag)
	args.TxTypeHandler = &testscommon.TxTypeHandlerMock{
		ComputeTransactionTypeCalled: func(data.TransactionHandler) (process.TransactionType, process.TransactionType, bool) {
			return process.BuiltInFunctionCall, process.BuiltInFunctionCall, false
		},
	}
	gas, err := NewGasComputation(args.EconomicsFee, args.TxTypeHandler, args.EnableEpochsHandler)
	require.NoError(t, err)
	args.GasHandler = gas
	tx := &transaction.Transaction{
		SndAddr: bytes.Repeat([]byte{1}, 32), RcvAddr: bytes.Repeat([]byte{0}, 32),
		Value: big.NewInt(0), GasLimit: 100000, GasPrice: 1,
		Data: []byte("ESDTTransfer@544f4b454e2d616263646566@01"),
	}
	hash, err := core.CalculateHash(args.Marshalizer, args.Hasher, tx)
	require.NoError(t, err)
	args.DataPool = &testscommon.ShardedDataStub{
		ShardDataStoreCalled: func(string) storage.Cacher {
			return &qualF6ReservationCache{key: hash, tx: tx}
		},
	}
	calls := 0
	args.TxProcessor = &qualF6ReservationConsumer{
		TxProcessorMock: &testscommon.TxProcessorMock{
			ProcessTransactionCalled: func(*transaction.Transaction) (vmcommon.ReturnCode, error) {
				t.Fatal("normal destination lost its reservation")
				return vmcommon.ExecutionFailed, vm.ErrDRWAExecution
			},
		},
		observe: func(actual *transaction.Transaction, actualHash []byte, src, dst uint32, reserved uint64) (vmcommon.ReturnCode, error) {
			calls++
			require.Equal(t, tx, actual)
			require.Equal(t, hash, actualHash)
			require.Equal(t, uint32(1), src)
			require.Zero(t, dst)
			require.Equal(t, tx.GasLimit, reserved)
			require.Equal(t, reserved, gas.GasProvided(hash))
			require.Zero(t, gas.GasRefunded(hash))
			require.Zero(t, gas.GasPenalized(hash))
			return vmcommon.ExecutionFailed, vm.ErrDRWAExecution
		},
	}
	p, err := NewTransactionPreprocessor(args)
	require.NoError(t, err)
	p.AddTxForCurrentBlock(hash, tx, 1, 0)
	mb := &block.MiniBlock{SenderShardID: 1, ReceiverShardID: 0, Type: block.TxBlock, TxHashes: [][]byte{hash}}
	mbHash, e := core.CalculateHash(args.Marshalizer, args.Hasher, mb)
	require.NoError(t, e)
	header := &block.Header{MiniBlockHeaders: []block.MiniBlockHeader{{Hash: mbHash, TxCount: 1}}}
	err = p.processTxsToMe(header, &block.Body{MiniBlocks: []*block.MiniBlock{mb}}, haveTimeTrue)
	require.ErrorIs(t, err, vm.ErrDRWAExecution)
	require.Equal(t, 1, calls)
}

type qualF6ReservationCache struct {
	storage.Cacher
	key []byte
	tx  *transaction.Transaction
}

func (c *qualF6ReservationCache) Peek(key []byte) (interface{}, bool) {
	if bytes.Equal(key, c.key) {
		return c.tx, true
	}
	return nil, false
}
func (c *qualF6ReservationCache) IsInterfaceNil() bool { return c == nil }
