package processorV2

import (
	"errors"
	"math"
	"math/big"
	"testing"

	"github.com/multiversx/mx-chain-core-go/core"
	"github.com/multiversx/mx-chain-core-go/data"
	"github.com/multiversx/mx-chain-core-go/data/smartContractResult"
	nativeTx "github.com/multiversx/mx-chain-core-go/data/transaction"
	"github.com/multiversx/mx-chain-go/process"
	"github.com/multiversx/mx-chain-go/process/mock"
	"github.com/multiversx/mx-chain-go/process/smartContract/scrCommon"
	"github.com/multiversx/mx-chain-go/testscommon"
	"github.com/multiversx/mx-chain-go/testscommon/cache"
	"github.com/multiversx/mx-chain-go/vm"
	vmcommon "github.com/multiversx/mx-chain-vm-common-go"
	"github.com/stretchr/testify/require"
)

type x58R52TerminalOwner struct {
	scrCommon.DRWADirectHolderOwner
	check func(*smartContractResult.SmartContractResult, []byte) (bool, error)
	run   func(*smartContractResult.SmartContractResult, []byte,
		func(*nativeTx.Transaction, uint32, uint64, uint64, uint64) (*big.Int, *big.Int, error)) (*scrCommon.NativeDirectFTTerminalEconomics, error)
}

func (o *x58R52TerminalOwner) IsInterfaceNil() bool { return o == nil }
func (o *x58R52TerminalOwner) CheckIncomingValueSCR(result *smartContractResult.SmartContractResult, hash []byte) (bool, error) {
	return o.check(result, hash)
}

func TestX58R52NativeSourceTerminalInstalledSCRDispatch(t *testing.T) {
	args := createMockSmartContractProcessorArguments()
	effects := fresh19ObserveFailureEffects(&args)
	result := &smartContractResult.SmartContractResult{Value: big.NewInt(0), Data: []byte("DRWASettlementReceipt@TEST-ONLY")}
	hash, err := core.CalculateHash(args.Marshalizer, args.Hasher, result)
	require.NoError(t, err)
	owner := &x58R52TerminalOwner{}
	checks, terminals := 0, 0
	owner.check = func(got *smartContractResult.SmartContractResult, gotHash []byte) (bool, error) {
		checks++
		require.Same(t, result, got)
		require.Equal(t, hash, gotHash)
		return true, vm.ErrDRWAExecution
	}
	owner.run = func(got *smartContractResult.SmartContractResult, gotHash []byte,
		_ func(*nativeTx.Transaction, uint32, uint64, uint64, uint64) (*big.Int, *big.Int, error)) (*scrCommon.NativeDirectFTTerminalEconomics, error) {
		terminals++
		require.Same(t, result, got)
		require.Equal(t, hash, gotHash)
		return nil, nil // the installed owner has authenticated an exact duplicate
	}
	args.DRWADirectHolderOwner = owner
	sc, err := NewSmartContractProcessorV2(args)
	require.NoError(t, err)
	sc.economicsFee = &x58R52TerminalFee{compute: func(gas uint64) *big.Int { return big.NewInt(int64(gas)) }}
	code, err := sc.ProcessSmartContractResult(result)
	require.NoError(t, err)
	require.Equal(t, vmcommon.Ok, code)
	require.Equal(t, 1, checks)
	require.Equal(t, 1, terminals)
	require.Empty(t, *effects, "a duplicate cannot load accounts or charge again")
}

func (o *x58R52TerminalOwner) ExecuteSourceTerminal(result *smartContractResult.SmartContractResult,
	hash []byte, quote func(*nativeTx.Transaction, uint32, uint64, uint64, uint64) (*big.Int, *big.Int, error)) (*scrCommon.NativeDirectFTTerminalEconomics, error) {
	return o.run(result, hash, quote)
}

type x58R52TerminalFee struct {
	process.FeeHandler
	compute func(uint64) *big.Int
}

func (f *x58R52TerminalFee) ComputeFeeForProcessingInEpoch(_ data.TransactionWithFeeHandler, gas uint64, _ uint32) *big.Int {
	return f.compute(gas)
}

func TestX58R52NativeSourceTerminalDispatchAndAccounting(t *testing.T) {
	hash := []byte("TEST-ONLY terminal result hash")
	result := &smartContractResult.SmartContractResult{Data: []byte("DRWASettlementReceipt@synthetic")}
	fee := &x58R52TerminalFee{compute: func(gas uint64) *big.Int { return big.NewInt(int64(gas)) }}
	owner := &x58R52TerminalOwner{}
	charged, refunded := 0, 0
	cache := cache.NewCacherMock()
	sc := &scProcessor{drwaDirectHolderOwner: owner, economicsFee: fee,
		txFeeHandler: &mock.FeeAccumulatorStub{ProcessTransactionFeeCalled: func(amount, reward *big.Int, got []byte) {
			charged++
			require.Equal(t, big.NewInt(2), amount)
			require.Zero(t, reward.Sign())
			require.Equal(t, hash, got)
		}},
		gasHandler: &testscommon.GasHandlerStub{SetGasRefundedCalled: func(gas uint64, got []byte) {
			refunded++
			require.EqualValues(t, 1, gas)
			require.Equal(t, hash, got)
		}}, vmOutputCacher: cache}
	owner.run = func(got *smartContractResult.SmartContractResult, gotHash []byte,
		quote func(*nativeTx.Transaction, uint32, uint64, uint64, uint64) (*big.Int, *big.Int, error)) (*scrCommon.NativeDirectFTTerminalEconomics, error) {
		require.Same(t, result, got)
		require.Equal(t, hash, gotHash)
		atomic, refund, err := quote(&nativeTx.Transaction{}, 3, 3, 2, 1)
		require.NoError(t, err)
		require.Equal(t, big.NewInt(2), atomic)
		require.Equal(t, big.NewInt(1), refund)
		return &scrCommon.NativeDirectFTTerminalEconomics{FeeAtomic: atomic, RefundAtomic: refund,
			ChargedGas: 2, RefundGas: 1, ResultHash: hash}, nil
	}
	code, handled, err := sc.tryNativeSourceTerminal(result, hash, vm.ErrDRWAExecution)
	require.NoError(t, err)
	require.True(t, handled)
	require.Equal(t, vmcommon.Ok, code)
	require.Equal(t, 1, charged)
	require.Equal(t, 1, refunded)
	stored, ok := cache.Get(hash)
	require.True(t, ok)
	require.Equal(t, uint64(1), stored.(*vmcommon.VMOutput).GasRemaining)

	owner.run = func(*smartContractResult.SmartContractResult, []byte,
		func(*nativeTx.Transaction, uint32, uint64, uint64, uint64) (*big.Int, *big.Int, error)) (*scrCommon.NativeDirectFTTerminalEconomics, error) {
		return nil, nil // authenticated already-completed duplicate
	}
	code, handled, err = sc.tryNativeSourceTerminal(result, hash, vm.ErrDRWAExecution)
	require.NoError(t, err)
	require.True(t, handled)
	require.Equal(t, vmcommon.Ok, code)
	require.Equal(t, 1, charged)
	require.Equal(t, 1, refunded)

	for _, malformed := range []*scrCommon.NativeDirectFTTerminalEconomics{
		{RefundAtomic: big.NewInt(1), ChargedGas: 2, ResultHash: hash},
		{FeeAtomic: big.NewInt(2), ChargedGas: 2, ResultHash: hash},
		{FeeAtomic: big.NewInt(2), RefundAtomic: big.NewInt(1), ResultHash: hash},
		{FeeAtomic: big.NewInt(2), RefundAtomic: big.NewInt(1), ChargedGas: 2, ResultHash: []byte("other")},
	} {
		owner.run = func(*smartContractResult.SmartContractResult, []byte,
			func(*nativeTx.Transaction, uint32, uint64, uint64, uint64) (*big.Int, *big.Int, error)) (*scrCommon.NativeDirectFTTerminalEconomics, error) {
			return malformed, nil
		}
		code, handled, err = sc.tryNativeSourceTerminal(result, hash, vm.ErrDRWAExecution)
		require.True(t, handled)
		require.Equal(t, vmcommon.ExecutionFailed, code)
		require.ErrorIs(t, err, vm.ErrDRWAExecution)
		require.Equal(t, 1, charged)
	}
	refused := errors.New("TEST-ONLY terminal refusal")
	owner.run = func(*smartContractResult.SmartContractResult, []byte,
		func(*nativeTx.Transaction, uint32, uint64, uint64, uint64) (*big.Int, *big.Int, error)) (*scrCommon.NativeDirectFTTerminalEconomics, error) {
		return nil, refused
	}
	code, handled, err = sc.tryNativeSourceTerminal(result, hash, vm.ErrDRWAExecution)
	require.True(t, handled)
	require.Equal(t, vmcommon.ExecutionFailed, code)
	require.ErrorIs(t, err, refused)
}

func TestX58R52NativeSourceTerminalQuoteAndSelectionRefusals(t *testing.T) {
	result := &smartContractResult.SmartContractResult{Data: []byte("DRWARefundEnvelope@synthetic")}
	hash := []byte("TEST-ONLY result")
	fee := &x58R52TerminalFee{compute: func(gas uint64) *big.Int { return big.NewInt(int64(gas)) }}
	owner := &x58R52TerminalOwner{}
	sc := &scProcessor{drwaDirectHolderOwner: owner, economicsFee: fee}
	for _, input := range []struct {
		result  *smartContractResult.SmartContractResult
		pending error
	}{
		{nil, vm.ErrDRWAExecution},
		{result, nil},
		{&smartContractResult.SmartContractResult{Data: []byte("ordinary")}, vm.ErrDRWAExecution},
	} {
		code, handled, err := sc.tryNativeSourceTerminal(input.result, hash, input.pending)
		require.False(t, handled)
		require.NoError(t, err)
		require.Equal(t, vmcommon.ExecutionFailed, code)
	}
	_, handled, err := (&scProcessor{}).tryNativeSourceTerminal(result, hash, vm.ErrDRWAExecution)
	require.False(t, handled)
	require.NoError(t, err)
	sc.economicsFee = nil
	_, handled, err = sc.tryNativeSourceTerminal(result, hash, vm.ErrDRWAExecution)
	require.True(t, handled)
	require.ErrorIs(t, err, vm.ErrDRWAExecution)
	sc.economicsFee = fee
	for _, args := range []struct {
		original                      *nativeTx.Transaction
		destination, terminal, refund uint64
	}{
		{nil, 3, 2, 1},
		{&nativeTx.Transaction{}, 0, 2, 1},
		{&nativeTx.Transaction{}, 3, 0, 1},
		{&nativeTx.Transaction{}, math.MaxUint64, 2, 1},
		{&nativeTx.Transaction{}, math.MaxUint64 - 2, 2, 1},
	} {
		owner.run = func(_ *smartContractResult.SmartContractResult, _ []byte,
			quote func(*nativeTx.Transaction, uint32, uint64, uint64, uint64) (*big.Int, *big.Int, error)) (*scrCommon.NativeDirectFTTerminalEconomics, error) {
			_, _, e := quote(args.original, 3, args.destination, args.terminal, args.refund)
			return nil, e
		}
		_, handled, err = sc.tryNativeSourceTerminal(result, hash, vm.ErrDRWAExecution)
		require.True(t, handled)
		require.ErrorIs(t, err, vm.ErrDRWAExecution)
	}
	for _, compute := range []func(uint64) *big.Int{
		func(uint64) *big.Int { return nil },
		func(gas uint64) *big.Int {
			if gas == 1 {
				return big.NewInt(-1)
			}
			return big.NewInt(int64(gas))
		},
		func(gas uint64) *big.Int {
			if gas == 3 {
				return big.NewInt(0)
			}
			return big.NewInt(int64(gas))
		},
		func(gas uint64) *big.Int {
			if gas == 6 {
				return big.NewInt(7)
			}
			return big.NewInt(int64(gas))
		},
	} {
		fee.compute = compute
		owner.run = func(_ *smartContractResult.SmartContractResult, _ []byte,
			quote func(*nativeTx.Transaction, uint32, uint64, uint64, uint64) (*big.Int, *big.Int, error)) (*scrCommon.NativeDirectFTTerminalEconomics, error) {
			_, _, e := quote(&nativeTx.Transaction{}, 3, 3, 2, 1)
			return nil, e
		}
		_, handled, err = sc.tryNativeSourceTerminal(result, hash, vm.ErrDRWAExecution)
		require.True(t, handled)
		require.ErrorIs(t, err, vm.ErrDRWAExecution)
	}
}
