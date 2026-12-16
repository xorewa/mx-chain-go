package drwa_test

import (
	"math/big"
	"sync"
	"testing"

	"github.com/multiversx/mx-chain-core-go/core"
	"github.com/multiversx/mx-chain-core-go/data"
	"github.com/multiversx/mx-chain-core-go/data/smartContractResult"
	"github.com/multiversx/mx-chain-go/common"
	"github.com/multiversx/mx-chain-go/process"
	"github.com/multiversx/mx-chain-go/process/drwa"
	"github.com/multiversx/mx-chain-go/process/mock"
	"github.com/multiversx/mx-chain-go/process/smartContract"
	"github.com/multiversx/mx-chain-go/process/smartContract/processorV2"
	"github.com/multiversx/mx-chain-go/process/smartContract/scrCommon"
	nativeValidation "github.com/multiversx/mx-chain-go/process/transaction"
	"github.com/multiversx/mx-chain-go/sharding"
	"github.com/multiversx/mx-chain-go/state"
	"github.com/multiversx/mx-chain-go/testscommon"
	"github.com/multiversx/mx-chain-go/testscommon/cache"
	vmcommon "github.com/multiversx/mx-chain-vm-common-go"
	"github.com/multiversx/mx-chain-vm-common-go/builtInFunctions"
	"github.com/stretchr/testify/require"
)

type x40NativeHook struct {
	*testscommon.BlockChainHookStub
}

func (*x40NativeHook) CheckDRWADirectHolderBuiltinCounters(*vmcommon.ContractCallInput) error {
	return nil
}

func x40NativeV2Args(source nativeValidation.NativeValidationSource, coordinator sharding.Coordinator,
	accounts state.AccountsAdapter, builtInCost uint64) scrCommon.ArgsNewSmartContractProcessor {
	schedule := map[string]map[string]uint64{
		common.BuiltInCost:       {core.BuiltInFunctionESDTTransfer: builtInCost},
		common.BaseOperationCost: {"StorePerByte": 1, "PersistPerByte": 1},
	}
	return scrCommon.ArgsNewSmartContractProcessor{
		VmContainer: &mock.VMContainerMock{}, ArgsParser: smartContract.NewArgumentParser(),
		Hasher: source.Hasher, Marshalizer: source.ProtoMarshalizer,
		AccountsDB: accounts, BlockChainHook: &x40NativeHook{BlockChainHookStub: &testscommon.BlockChainHookStub{}},
		BuiltInFunctions: builtInFunctions.NewBuiltInFunctionContainer(),
		PubkeyConv:       source.Converter, ShardCoordinator: coordinator,
		ScrForwarder: &mock.IntermediateTransactionHandlerMock{},
		TxFeeHandler: &mock.FeeAccumulatorStub{},
		EconomicsFee: source.FeeHandler,
		TxTypeHandler: &testscommon.TxTypeHandlerMock{ComputeTransactionTypeCalled: func(data.TransactionHandler) (process.TransactionType, process.TransactionType, bool) {
			return process.BuiltInFunctionCall, process.BuiltInFunctionCall, false
		}},
		GasHandler:      &testscommon.GasHandlerStub{},
		GasSchedule:     testscommon.NewGasScheduleNotifierMock(schedule),
		TxLogsProcessor: &mock.TxLogsProcessorStub{}, BadTxForwarder: &mock.IntermediateTransactionHandlerMock{},
		EnableEpochsHandler: source.EnableEpochsHandler, VMOutputCacher: cache.NewCacherMock(),
		WasmVMChangeLocker: &sync.RWMutex{},
	}
}

// The same signed original is source-committed, recipient-settled, forwarded
// through the installed V2 result owner, then source-completed in one run.
// Only topology, roster and Q01 tariffs are synthetic.
func TestC2JO251PaidContinuation(t *testing.T) {
	x40TestPaidContinuation(t, false)
}

func TestX58R52PaidContinuationOwnerTerminal(t *testing.T) {
	x40TestPaidContinuation(t, true)
}

func x40TestPaidContinuation(t *testing.T, ownerTerminal bool) {
	run := drwa.X40RunPaidContinuationWithV2
	if ownerTerminal {
		run = drwa.X40RunPaidContinuationWithV2OwnerTerminal
	}
	run(t, func(t *testing.T, ctx drwa.X40FundedSourceContext) (*vmcommon.VMOutput, error) {
		cached := cache.NewCacherMock()
		var charged []*big.Int
		args := x40NativeV2Args(ctx.Source, ctx.Source.Coordinator, ctx.Accounts, ctx.BuiltInCost)
		args.DRWADirectHolderOwner = ctx.Owner
		args.VMOutputCacher = cached
		args.TxFeeHandler = &mock.FeeAccumulatorStub{ProcessTransactionFeeCalled: func(fee, _ *big.Int, hash []byte) {
			require.Equal(t, ctx.Hash, hash)
			charged = append(charged, new(big.Int).Set(fee))
		}}
		sc, err := processorV2.NewSmartContractProcessorV2(args)
		require.NoError(t, err)
		payer, err := ctx.Accounts.GetExistingAccount(ctx.Transaction.SndAddr)
		require.NoError(t, err)
		code, err := sc.ExecuteDRWADirectHolderOriginal(ctx.Transaction, payer.(state.UserAccountHandler), nil, ctx.Lease)
		require.NoError(t, err)
		require.Equal(t, vmcommon.Ok, code)
		require.Len(t, charged, 1)
		observed, ok := cached.Get(ctx.Hash)
		require.True(t, ok)
		out, ok := observed.(*vmcommon.VMOutput)
		require.True(t, ok)
		t.Logf("X40_V2_SOURCE_PREPAY original=%x source_fee=%s retained_gas=%d", ctx.Hash, charged[0], out.GasRemaining)
		return out, nil
	}, func(t *testing.T, ctx drwa.X40FundedDestinationContext) (*vmcommon.VMOutput, *smartContractResult.SmartContractResult, error) {
		var forwarded []data.TransactionHandler
		var fees []*big.Int
		var epochs []uint32
		cached := cache.NewCacherMock()
		nativeEpochFee, ok := ctx.Source.FeeHandler.(interface {
			ComputeFeeForProcessingInEpoch(data.TransactionWithFeeHandler, uint64, uint32) *big.Int
		})
		require.True(t, ok)
		gas := &testscommon.GasHandlerStub{
			ComputeGasProvidedByTxCalled: func(_, _ uint32, tx data.TransactionHandler) (uint64, uint64, error) {
				require.Same(t, ctx.Transaction, tx)
				return 0, ctx.Reserved, nil
			},
			GasRefundedCalled:  func([]byte) uint64 { return 0 },
			GasPenalizedCalled: func([]byte) uint64 { return 0 },
		}
		fee := &x40V2EpochFee{FeeHandler: ctx.Source.FeeHandler,
			epoch: func(tx data.TransactionWithFeeHandler, gas uint64, epoch uint32) *big.Int {
				epochs = append(epochs, epoch)
				return nativeEpochFee.ComputeFeeForProcessingInEpoch(tx, gas, epoch)
			}}
		schedule := map[string]map[string]uint64{
			common.BuiltInCost:       {core.BuiltInFunctionESDTTransfer: 200000},
			common.BaseOperationCost: {"StorePerByte": 1, "PersistPerByte": 1},
		}
		args := scrCommon.ArgsNewSmartContractProcessor{
			VmContainer: &mock.VMContainerMock{}, ArgsParser: smartContract.NewArgumentParser(),
			Hasher: ctx.Source.Hasher, Marshalizer: ctx.Source.ProtoMarshalizer,
			AccountsDB: ctx.Accounts, BlockChainHook: &testscommon.BlockChainHookStub{},
			BuiltInFunctions: builtInFunctions.NewBuiltInFunctionContainer(),
			PubkeyConv:       ctx.Source.Converter, ShardCoordinator: ctx.Coordinator,
			ScrForwarder: &mock.IntermediateTransactionHandlerMock{AddIntermediateTransactionsCalled: func(txs []data.TransactionHandler, hash []byte) error {
				require.Equal(t, ctx.Hash, hash)
				forwarded = append(forwarded, txs...)
				return nil
			}},
			TxFeeHandler: &mock.FeeAccumulatorStub{ProcessTransactionFeeCalled: func(amount, _ *big.Int, hash []byte) {
				require.Equal(t, ctx.Hash, hash)
				fees = append(fees, new(big.Int).Set(amount))
			}},
			EconomicsFee: fee, TxTypeHandler: &testscommon.TxTypeHandlerMock{}, GasHandler: gas,
			GasSchedule:     testscommon.NewGasScheduleNotifierMock(schedule),
			TxLogsProcessor: &mock.TxLogsProcessorStub{}, BadTxForwarder: &mock.IntermediateTransactionHandlerMock{},
			EnableEpochsHandler: ctx.Source.EnableEpochsHandler, VMOutputCacher: cached,
			WasmVMChangeLocker: &sync.RWMutex{},
		}
		sc, err := processorV2.NewSmartContractProcessorV2(args)
		require.NoError(t, err)
		code, err := processorV2.NewTestScProcessor(sc).ExecuteNativeDestinationSettlementForTest(
			ctx.Owner, ctx.Transaction, ctx.Hash, ctx.Input, ctx.Reserved)
		require.NoError(t, err)
		require.Equal(t, vmcommon.Ok, code)
		require.Len(t, forwarded, 1)
		require.Equal(t, []uint32{ctx.SourceEpoch}, epochs)
		result, ok := forwarded[0].(*smartContractResult.SmartContractResult)
		require.True(t, ok)
		require.Equal(t, ctx.Hash, result.OriginalTxHash)
		require.Equal(t, ctx.Hash, result.PrevTxHash)
		require.Equal(t, ctx.Transaction.RcvAddr, result.SndAddr)
		require.Equal(t, ctx.Transaction.SndAddr, result.RcvAddr)
		require.Len(t, fees, 1)
		require.Equal(t, nativeEpochFee.ComputeFeeForProcessingInEpoch(ctx.Transaction, 300, ctx.SourceEpoch), fees[0])
		observed, ok := cached.Get(ctx.Hash)
		require.True(t, ok)
		output, ok := observed.(*vmcommon.VMOutput)
		require.True(t, ok)
		t.Logf("X40_V2_SAME_ORIGINAL hash=%x destination_gas=300 result_gas=%d fee=%s", ctx.Hash, result.GasLimit, fees[0])
		return output, result, nil
	})
}

type x40V2EpochFee struct {
	process.FeeHandler
	epoch func(data.TransactionWithFeeHandler, uint64, uint32) *big.Int
}

func (f *x40V2EpochFee) ComputeFeeForProcessingInEpoch(tx data.TransactionWithFeeHandler, gas uint64, epoch uint32) *big.Int {
	return f.epoch(tx, gas, epoch)
}
