package processorV2

import (
	"bytes"
	"errors"
	"fmt"
	"math"
	"math/big"
	"testing"

	"github.com/multiversx/mx-chain-core-go/core"
	"github.com/multiversx/mx-chain-core-go/data"
	"github.com/multiversx/mx-chain-core-go/data/smartContractResult"
	"github.com/multiversx/mx-chain-core-go/data/transaction"
	"github.com/multiversx/mx-chain-core-go/hashing/blake2b"
	"github.com/multiversx/mx-chain-core-go/marshal"
	"github.com/multiversx/mx-chain-go/process"
	"github.com/multiversx/mx-chain-go/process/mock"
	"github.com/multiversx/mx-chain-go/process/smartContract"
	"github.com/multiversx/mx-chain-go/process/smartContract/scrCommon"
	"github.com/multiversx/mx-chain-go/sharding"
	"github.com/multiversx/mx-chain-go/testscommon"
	"github.com/multiversx/mx-chain-go/testscommon/economicsmocks"
	"github.com/multiversx/mx-chain-go/testscommon/marshallerMock"
	"github.com/multiversx/mx-chain-go/vm"
	vmcommon "github.com/multiversx/mx-chain-vm-common-go"
	"github.com/stretchr/testify/require"
)

func sp280AccountingProcessor(t *testing.T) *scProcessor {
	coordinator, err := sharding.NewMultiShardCoordinator(2, 0)
	require.NoError(t, err)
	return &scProcessor{shardCoordinator: coordinator, marshalizer: &marshal.GogoProtoMarshalizer{}, hasher: blake2b.NewBlake2b(), economicsFee: &economicsmocks.EconomicsHandlerMock{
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
	wantSCRHash, err := core.CalculateHash(sc.marshalizer, sc.hasher, scr)
	require.NoError(t, err)
	require.Equal(t, wantSCRHash, a.RefundSCRHash)
	codec := sc.marshalizer
	sentinel := errors.New("native carrier hash fault")
	sc.marshalizer = &marshallerMock.MarshalizerStub{MarshalCalled: func(interface{}) ([]byte, error) { return nil, sentinel }}
	_, err = sc.drwaNativeSuccessAccounting(tx, hash, body, []data.TransactionHandler{scr}, big.NewInt(128), true)
	require.ErrorIs(t, err, sentinel)
	sc.marshalizer = codec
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
	require.Empty(t, a.RefundSCRHash)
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

// A physical accounting owner is the only path into RecordAccounting. Drive
// both existing processor handoffs through the native call wrapper, rather
// than bypassing its Begin/ownership check or counting cross-package coverage.
type sp280ProcessorAccountingPhysical struct {
	qualSP281CLaneFPhysical
	writes   []vm.DRWANativeAccounting
	writeErr error
}

func (*sp280ProcessorAccountingPhysical) DRWANativeAccountingEnabled(vm.DRWANativeCallHandoff) bool {
	return true
}
func (p *sp280ProcessorAccountingPhysical) RecordDRWANativeAccounting(_ vm.DRWANativeCallHandoff, a vm.DRWANativeAccounting) error {
	p.writes = append(p.writes, a)
	return p.writeErr
}

func TestQualSP280NativeProcessorAccountingHandoffs(t *testing.T) {
	for _, refusal := range []bool{false, true} {
		for _, mode := range []string{"accepted", "accounting-error", "writer-error"} {
			t.Run(fmt.Sprintf("refusal=%v/%s", refusal, mode), func(t *testing.T) {
				physical := &sp280ProcessorAccountingPhysical{qualSP281CLaneFPhysical: qualSP281CLaneFPhysical{VMExecutionHandlerStub: &mock.VMExecutionHandlerStub{}, configured: true}}
				writerErr := errors.New("native receipt writer fault")
				if mode == "writer-error" {
					physical.writeErr = writerErr
				}
				remote := make([]byte, 32)
				remote[0], remote[31] = 1, 1
				local := bytes.Clone(core.ESDTSCAddress)
				tx := &transaction.Transaction{SndAddr: remote, RcvAddr: local, Value: big.NewInt(0), GasPrice: 2, GasLimit: 100, Data: []byte("DRWARegisterBootstrapIntent@00")}
				args := createMockSmartContractProcessorArguments()
				args.ArgsParser = smartContract.NewArgumentParser()
				args.VmContainer = &mock.VMContainerMock{GetCalled: func([]byte) (vmcommon.VMExecutionHandler, error) { return physical, nil }}
				args.ShardCoordinator = &mock.CoordinatorStub{ComputeIdCalled: func(address []byte) uint32 {
					if bytes.Equal(address, remote) {
						return 1
					}
					return 0
				}}
				args.TxTypeHandler = &testscommon.TxTypeHandlerMock{ComputeTransactionTypeCalled: func(data.TransactionHandler) (process.TransactionType, process.TransactionType, bool) {
					return process.SCInvoking, process.SCInvoking, false
				}}
				economics := sp280AccountingProcessor(t).economicsFee.(*economicsmocks.EconomicsHandlerMock)
				economics.DeveloperPercentageCalled = func() float64 { return 0 }
				args.EconomicsFee = economics
				processor, err := NewSmartContractProcessorV2(args)
				require.NoError(t, err)
				hash := []byte("original")
				output := &vmcommon.VMOutput{GasRefund: big.NewInt(0)}
				if mode == "accounting-error" {
					if refusal {
						tx.GasLimit = 9
					} else {
						output.GasRemaining = 20
					}
				}
				code, err := scrCommon.WithDRWANativeCall(args.VmContainer, args.WasmVMChangeLocker, args.AccountsDB, tx, nil, func(call *scrCommon.DRWANativeCall) (vmcommon.ReturnCode, error) {
					require.NoError(t, call.Begin(tx, args.AccountsDB, nil, nil))
					require.True(t, call.AccountingEnabled())
					if refusal {
						return vmcommon.UserError, processor.processIfErrorWithAddedLogs(nil, tx, &failureContext{txHash: hash, errorMessage: "synthetic refusal"}, call)
					}
					return processor.finishSCExecution(nil, hash, tx, output, 0, call)
				})
				if mode == "accounting-error" {
					require.Error(t, err)
					require.Empty(t, physical.writes)
					return
				}
				require.Len(t, physical.writes, 1)
				a := physical.writes[0]
				require.Equal(t, hash, a.OriginalHash)
				require.Equal(t, uint64(90), a.ChargedGas)
				require.Equal(t, big.NewInt(180), a.FeeAtomic)
				require.Equal(t, refusal, a.Refused)
				if mode == "writer-error" {
					require.ErrorIs(t, err, vm.ErrDRWAExecution)
					require.Equal(t, vmcommon.ExecutionFailed, code)
					return
				}
				require.NoError(t, err)
				if refusal {
					require.Equal(t, vmcommon.UserError, code)
				} else {
					require.Equal(t, vmcommon.Ok, code)
				}
			})
		}
	}
}
