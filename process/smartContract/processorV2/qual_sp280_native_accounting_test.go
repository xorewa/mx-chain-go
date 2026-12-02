package processorV2

import (
	"math"
	"math/big"
	"testing"

	"github.com/multiversx/mx-chain-core-go/data"
	"github.com/multiversx/mx-chain-core-go/data/smartContractResult"
	"github.com/multiversx/mx-chain-core-go/data/transaction"
	"github.com/multiversx/mx-chain-go/sharding"
	"github.com/multiversx/mx-chain-go/testscommon/economicsmocks"
	"github.com/multiversx/mx-chain-go/vm"
	vmcommon "github.com/multiversx/mx-chain-vm-common-go"
	"github.com/stretchr/testify/require"
)

func sp280AccountingProcessor(t *testing.T) *scProcessor {
	coordinator, err := sharding.NewMultiShardCoordinator(2, 0)
	require.NoError(t, err)
	return &scProcessor{shardCoordinator: coordinator, economicsFee: &economicsmocks.EconomicsHandlerMock{
		ComputeGasLimitCalled: func(data.TransactionWithFeeHandler) uint64 { return 10 },
		ComputeFeeForProcessingCalled: func(_ data.TransactionWithFeeHandler, gas uint64) *big.Int {
			return new(big.Int).Mul(new(big.Int).SetUint64(gas), big.NewInt(2))
		},
		ComputeMoveBalanceFeeCalled: func(data.TransactionWithFeeHandler) *big.Int { return big.NewInt(30) },
		ComputeTxFeeCalled:          func(data.TransactionWithFeeHandler) *big.Int { return big.NewInt(210) },
	}}
}

func TestQualSP280NativeFeePartition(t *testing.T) {
	sc := sp280AccountingProcessor(t)
	local, remote := make([]byte, 32), make([]byte, 32)
	local[0], remote[0], remote[31] = 1, 1, 1
	require.True(t, sc.isSelfShard(local))
	require.False(t, sc.isSelfShard(remote))
	hash := []byte("original")
	tx := &transaction.Transaction{SndAddr: remote, RcvAddr: local, GasLimit: 100}
	scr := &smartContractResult.SmartContractResult{OriginalTxHash: hash, PrevTxHash: hash, SndAddr: local, RcvAddr: remote, Value: big.NewInt(40)}
	body := &vmcommon.VMOutput{GasRemaining: 20, OutputAccounts: map[string]*vmcommon.OutputAccount{
		"local":  {Address: local, GasUsed: 1000},
		"remote": {Address: remote, GasUsed: 2, OutputTransfers: []vmcommon.OutputTransfer{{GasLimit: 5, GasLocked: 3}}},
	}}
	a, err := sc.drwaNativeSuccessAccounting(tx, hash, body, []data.TransactionHandler{scr}, big.NewInt(128), true)
	require.NoError(t, err)
	require.Equal(t, uint64(64), a.ChargedGas)
	require.Equal(t, uint64(20), a.RefundGas)
	require.Equal(t, big.NewInt(40), a.RefundAtomic)
	require.Equal(t, remote, a.RefundBeneficiary)
	require.True(t, a.NativeCompleted)
	require.False(t, a.LocalRefund)
	_, err = sc.drwaNativeSuccessAccounting(tx, hash, body, nil, big.NewInt(128), true)
	require.ErrorIs(t, err, vm.ErrDRWAExecution)
	_, err = sc.drwaNativeSuccessAccounting(tx, hash, body, []data.TransactionHandler{scr, scr}, big.NewInt(128), true)
	require.ErrorIs(t, err, vm.ErrDRWAExecution)
	_, err = sc.drwaNativeSuccessAccounting(tx, hash, body, nil, big.NewInt(129), true)
	require.ErrorIs(t, err, vm.ErrDRWAExecution)
	tx.SndAddr = local
	a, err = sc.drwaNativeSuccessAccounting(tx, hash, body, nil, big.NewInt(158), true)
	require.NoError(t, err)
	require.Equal(t, uint64(74), a.ChargedGas)
	require.True(t, a.LocalRefund)
	a, err = sc.drwaNativeSuccessAccounting(tx, hash, &vmcommon.VMOutput{}, nil, big.NewInt(210), true)
	require.NoError(t, err)
	require.Zero(t, a.RefundGas)
	require.Nil(t, a.RefundBeneficiary)
	require.False(t, a.LocalRefund)
	for _, bad := range []*vmcommon.VMOutput{
		{GasRemaining: 101},
		{OutputAccounts: map[string]*vmcommon.OutputAccount{"remote": {Address: remote, OutputTransfers: []vmcommon.OutputTransfer{{GasLimit: 101}}}}},
		{OutputAccounts: map[string]*vmcommon.OutputAccount{"remote": {Address: remote, OutputTransfers: []vmcommon.OutputTransfer{{GasLocked: 101}}}}},
		{OutputAccounts: map[string]*vmcommon.OutputAccount{"remote": {Address: remote, GasUsed: math.MaxUint64}}},
		{GasRemaining: 99},
	} {
		_, err = sc.drwaNativeSuccessAccounting(tx, hash, bad, nil, big.NewInt(1), false)
		require.Error(t, err)
	}
	a, err = sc.drwaNativeRefusalAccounting(tx, hash, big.NewInt(210))
	require.NoError(t, err)
	require.True(t, a.Refused)
	require.Equal(t, uint64(100), a.ChargedGas)
	tx.SndAddr = remote
	a, err = sc.drwaNativeRefusalAccounting(tx, hash, big.NewInt(180))
	require.NoError(t, err)
	require.Equal(t, uint64(90), a.ChargedGas)
	_, err = sc.drwaNativeRefusalAccounting(tx, hash, big.NewInt(179))
	require.ErrorIs(t, err, vm.ErrDRWAExecution)
	tx.GasLimit = 9
	_, err = sc.drwaNativeRefusalAccounting(tx, hash, big.NewInt(180))
	require.Error(t, err)
}
