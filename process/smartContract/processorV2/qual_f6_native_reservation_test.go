package processorV2

import (
	"bytes"
	"errors"
	"math/big"
	"testing"

	"github.com/multiversx/mx-chain-core-go/core"
	"github.com/multiversx/mx-chain-core-go/data"
	"github.com/multiversx/mx-chain-core-go/data/transaction"
	"github.com/multiversx/mx-chain-go/common"
	"github.com/multiversx/mx-chain-go/process"
	"github.com/multiversx/mx-chain-go/process/block/preprocess"
	"github.com/multiversx/mx-chain-go/testscommon"
	"github.com/multiversx/mx-chain-go/testscommon/enableEpochsHandlerMock"
	"github.com/multiversx/mx-chain-go/vm"
	vmcommon "github.com/multiversx/mx-chain-vm-common-go"
	"github.com/stretchr/testify/require"
)

// Read the native gas owner before and after normal reservation recording.
// No holder state, carrier funding, price admission or settlement is claimed.
func TestQualF6NativeDestinationReservationObservation(t *testing.T) {
	sc := sp280AccountingProcessor(t)
	remote, local := bytes.Repeat([]byte{1}, 32), bytes.Repeat([]byte{2}, 32)
	require.False(t, sc.isSelfShard(remote))
	require.True(t, sc.isSelfShard(local))
	types := &testscommon.TxTypeHandlerMock{
		ComputeTransactionTypeCalled: func(data.TransactionHandler) (process.TransactionType, process.TransactionType, bool) {
			return process.BuiltInFunctionCall, process.BuiltInFunctionCall, false
		},
	}
	gas, err := preprocess.NewGasComputation(sc.economicsFee, types, enableEpochsHandlerMock.NewEnableEpochsHandlerStub(common.SCDeployFlag))
	require.NoError(t, err)
	sc.gasHandler = gas
	tx := &transaction.Transaction{SndAddr: remote, RcvAddr: local, Value: big.NewInt(0), GasLimit: 100000, GasPrice: 1,
		Data: []byte("ESDTTransfer@544f4b454e2d616263646566@01")}
	hash, err := core.CalculateHash(sc.marshalizer, sc.hasher, tx)
	require.NoError(t, err)
	_, accepted, err := gas.ComputeGasProvidedByTx(sc.shardCoordinator.ComputeId(remote), sc.shardCoordinator.SelfId(), tx)
	require.NoError(t, err)
	require.Equal(t, tx.GasLimit, accepted)
	require.Zero(t, gas.GasProvided(hash))
	require.NoError(t, sc.verifyNativeDestinationReservation(tx, hash, accepted))
	require.Zero(t, gas.TotalGasProvided())
	gas.SetGasProvided(accepted, hash)
	require.NoError(t, sc.verifyNativeDestinationReservation(tx, hash, accepted))
	require.Equal(t, accepted, gas.TotalGasProvided())
	require.Zero(t, gas.TotalGasRefunded())
	require.Zero(t, gas.TotalGasPenalized())

	// A real accepted native reservation does not supply the missing
	// protected recipient owner. Exercise the actual V2 entry; no
	// application, SCR or accounting owner is fabricated.
	code, err := sc.ExecuteDRWANativeDestinationOriginalWithReservation(tx, nil, hash, accepted)
	require.Equal(t, vmcommon.ExecutionFailed, code)
	require.ErrorIs(t, err, vm.ErrDRWAExecution)
	require.Equal(t, accepted, gas.TotalGasProvided())
	require.Zero(t, gas.TotalGasRefunded())
	require.Zero(t, gas.TotalGasPenalized())

	// The ordinary same-shard route remains outside the recipient-only
	// observation, even with its own ordinary accepted gas.
	localTx := &transaction.Transaction{SndAddr: local, RcvAddr: local, Value: big.NewInt(0), GasLimit: 100000, GasPrice: 1}
	localHash, err := core.CalculateHash(sc.marshalizer, sc.hasher, localTx)
	require.NoError(t, err)
	_, localGas, err := gas.ComputeGasProvidedByTx(sc.shardCoordinator.SelfId(), sc.shardCoordinator.SelfId(), localTx)
	require.NoError(t, err)
	require.ErrorIs(t, sc.verifyNativeDestinationReservation(localTx, localHash, localGas), vm.ErrDRWAExecution)

	// A missing native gas owner, or the normal dependency being
	// unavailable, must not infer successful reservation/currentness.
	sc.gasHandler = nil
	code, err = sc.ExecuteDRWANativeDestinationOriginalWithReservation(tx, nil, hash, accepted)
	require.Equal(t, vmcommon.ExecutionFailed, code)
	require.ErrorIs(t, err, vm.ErrDRWAExecution)
	localFailure := errors.New("native reservation dependency unavailable")
	sc.gasHandler = &testscommon.GasHandlerStub{
		ComputeGasProvidedByTxCalled: func(uint32, uint32, data.TransactionHandler) (uint64, uint64, error) {
			return 0, 0, vm.DRWAConfigFault("native gas computation unavailable", localFailure)
		},
	}
	code, err = sc.ExecuteDRWANativeDestinationOriginalWithReservation(tx, nil, hash, accepted)
	require.Equal(t, vmcommon.ExecutionFailed, code)
	require.ErrorIs(t, err, vm.ErrDRWAExecution)
	require.ErrorIs(t, err, localFailure)
	require.Equal(t, vm.DRWANodeLocal, vm.ClassOfDRWAError(err))
	// An unclassified computation refusal retains its deterministic class;
	// the V2 boundary must not turn every gas error into a local stop.
	deterministicFailure := errors.New("native reservation computation refused")
	sc.gasHandler = &testscommon.GasHandlerStub{
		ComputeGasProvidedByTxCalled: func(uint32, uint32, data.TransactionHandler) (uint64, uint64, error) {
			return 0, 0, deterministicFailure
		},
	}
	code, err = sc.ExecuteDRWANativeDestinationOriginalWithReservation(tx, nil, hash, accepted)
	require.Equal(t, vmcommon.ExecutionFailed, code)
	require.ErrorIs(t, err, deterministicFailure)
	require.Equal(t, vm.DRWADeterministic, vm.ClassOfDRWAError(err))
	require.NotErrorIs(t, err, vm.ErrDRWAExecution)
}
