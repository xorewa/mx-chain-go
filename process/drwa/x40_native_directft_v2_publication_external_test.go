package drwa_test

import (
	"math/big"
	"path/filepath"
	"sync"
	"testing"

	"github.com/multiversx/mx-chain-core-go/core"
	"github.com/multiversx/mx-chain-core-go/data"
	"github.com/multiversx/mx-chain-core-go/data/smartContractResult"
	nativeTx "github.com/multiversx/mx-chain-core-go/data/transaction"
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
	"github.com/multiversx/mx-chain-go/vm"
	vmcommon "github.com/multiversx/mx-chain-vm-common-go"
	"github.com/multiversx/mx-chain-vm-common-go/builtInFunctions"
	"github.com/stretchr/testify/require"
)

type x40NativeHook struct {
	*testscommon.BlockChainHookStub
}

type x40ObservedOriginalOwner struct {
	*drwa.NativeDirectHolderOwner
	t *testing.T
}

func (o *x40ObservedOriginalOwner) ExecuteOriginal(tx *nativeTx.Transaction,
	auth *nativeValidation.LeaseOriginalAuthentication, input *vmcommon.ContractCallInput) (*vmcommon.VMOutput, error) {
	out, err := o.NativeDirectHolderOwner.ExecuteOriginal(tx, auth, input)
	o.t.Logf("Y07_O251_SOURCE_OWNER outcome=%v cause=%v gas_provided=%d", err, vm.DRWAOriginalError(err), input.GasProvided)
	return out, err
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
	x40TestPaidContinuationProfile(t, ownerTerminal, nil, nil, false)
}

// Red regression: source provision includes the V9 built-in and a retained
// total of 201290; the source should debit once and carry the retained leg.
func TestY07O251V9FundedSourceReservation(t *testing.T) {
	price := drwa.CarrierPrice{Source: 1000, Destination: 200000, Success: 70, Refund: 90, Completion: 200}
	x40TestPaidContinuationProfile(t, false, &price, big.NewInt(7), true)
}

func x40TestPaidContinuationProfile(t *testing.T, ownerTerminal bool, price *drwa.CarrierPrice, quantity *big.Int, sourceOnly bool) {
	run := drwa.X40RunPaidContinuationWithV2
	if ownerTerminal {
		run = drwa.X40RunPaidContinuationWithV2OwnerTerminal
	}
	source := func(t *testing.T, ctx drwa.X40FundedSourceContext) (*vmcommon.VMOutput, error) {
		cached := cache.NewCacherMock()
		var charged []*big.Int
		args := x40NativeV2Args(ctx.Source, ctx.Source.Coordinator, ctx.Accounts, ctx.BuiltInCost)
		if ctx.Measurement {
			active, e := common.LoadGasScheduleConfig(filepath.Join("..", "..", "cmd", "node", "config", "gasSchedules", "gasScheduleV9.toml"))
			require.NoError(t, e)
			args.GasSchedule = testscommon.NewGasScheduleNotifierMock(active)
		}
		args.DRWADirectHolderOwner = ctx.Owner
		if ctx.Measurement {
			args.DRWADirectHolderOwner = &x40ObservedOriginalOwner{NativeDirectHolderOwner: ctx.Owner, t: t}
		}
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
	}
	publisher := func(t *testing.T, ctx drwa.X40FundedDestinationContext) (*vmcommon.VMOutput, *smartContractResult.SmartContractResult, error) {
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
	}
	if price == nil {
		run(t, source, publisher)
	} else {
		require.True(t, sourceOnly)
		drwa.X40RunPaidSourceV9Measurement(t, source, *price, quantity)
	}
}

type x40V2EpochFee struct {
	process.FeeHandler
	epoch func(data.TransactionWithFeeHandler, uint64, uint32) *big.Int
}

func (f *x40V2EpochFee) ComputeFeeForProcessingInEpoch(tx data.TransactionWithFeeHandler, gas uint64, epoch uint32) *big.Int {
	return f.epoch(tx, gas, epoch)
}
