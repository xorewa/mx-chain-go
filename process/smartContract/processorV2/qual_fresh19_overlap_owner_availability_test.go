package processorV2

import (
	"bytes"
	"errors"
	"math/big"
	"testing"

	"github.com/multiversx/mx-chain-core-go/core"
	"github.com/multiversx/mx-chain-core-go/data"
	"github.com/multiversx/mx-chain-core-go/data/smartContractResult"
	"github.com/multiversx/mx-chain-core-go/data/transaction"
	vmData "github.com/multiversx/mx-chain-core-go/data/vm"
	"github.com/multiversx/mx-chain-go/process"
	"github.com/multiversx/mx-chain-go/process/mock"
	"github.com/multiversx/mx-chain-go/process/smartContract/scrCommon"
	nativeTx "github.com/multiversx/mx-chain-go/process/transaction"
	"github.com/multiversx/mx-chain-go/state"
	"github.com/multiversx/mx-chain-go/testscommon/marshallerMock"
	stateMock "github.com/multiversx/mx-chain-go/testscommon/state"
	"github.com/multiversx/mx-chain-go/vm"
	vmcommon "github.com/multiversx/mx-chain-vm-common-go"
	"github.com/stretchr/testify/require"
)

// TEST ONLY unavailable downstream SP2-45/46/47 settlement supplier. It
// never constructs or publishes a result and confers no authority.
type fresh19UnavailableSettlement struct {
	err   error
	calls int
}

func (s *fresh19UnavailableSettlement) ExecuteDestinationSettlement(_ *transaction.Transaction, _ []byte, _ *vmcommon.ContractCallInput, _ uint64,
	_ func(*vmcommon.VMOutput, uint64) (*smartContractResult.SmartContractResult, error),
	_ func(*vmcommon.VMOutput, *smartContractResult.SmartContractResult, uint64, uint32) error) (*vmcommon.VMOutput, error) {
	s.calls++
	return nil, s.err
}

// Only reads are expected; no output publication or state journal may occur.
func fresh19ExpectNoOwnerEffects(t *testing.T, args *scrCommon.ArgsNewSmartContractProcessor) {
	t.Helper()
	args.AccountsDB = &stateMock.AccountsStub{
		LoadAccountCalled: func([]byte) (vmcommon.AccountHandler, error) { t.Fatal("unexpected account load"); return nil, nil },
		SaveAccountCalled: func(vmcommon.AccountHandler) error { t.Fatal("unexpected account write"); return nil },
	}
	forward := &mock.IntermediateTransactionHandlerMock{AddIntermediateTransactionsCalled: func([]data.TransactionHandler, []byte) error { t.Fatal("unexpected output"); return nil }}
	args.ScrForwarder, args.BadTxForwarder = forward, forward
	args.TxFeeHandler = &mock.FeeAccumulatorStub{ProcessTransactionFeeCalled: func(*big.Int, *big.Int, []byte) { t.Fatal("unexpected fee") }}
	args.TxLogsProcessor = &mock.TxLogsProcessorStub{SaveLogCalled: func([]byte, data.TransactionHandler, []*vmcommon.LogEntry) error {
		t.Fatal("unexpected log")
		return nil
	}}
}

func TestQualFresh19SettlementOwnerUnavailable(t *testing.T) {
	args := createMockSmartContractProcessorArguments()
	fresh19ExpectNoOwnerEffects(t, &args)
	sc, err := NewSmartContractProcessorV2(args)
	require.NoError(t, err)
	offline := errors.New("test-only settlement service unavailable")
	for _, tc := range []struct {
		name    string
		failure error
	}{
		{"explicit service error", offline},
		{"service produced no result", nil},
	} {
		t.Run(tc.name, func(t *testing.T) {
			owner := &fresh19UnavailableSettlement{err: tc.failure}
			code, err := sc.executeNativeDestinationSettlement(owner, nil, nil, nil, 0)
			require.Equal(t, vmcommon.ExecutionFailed, code)
			require.ErrorIs(t, err, vm.ErrDRWAExecution)
			if tc.failure != nil {
				require.ErrorIs(t, err, tc.failure)
			}
			require.Equal(t, 1, owner.calls)
		})
	}
}

func TestQualFresh19SettlementBaselineDecoderUnavailable(t *testing.T) {
	args := createMockSmartContractProcessorArguments()
	fresh19ExpectNoOwnerEffects(t, &args)
	sc, err := NewSmartContractProcessorV2(args)
	require.NoError(t, err)
	offline := errors.New("test-only native result decoder unavailable")
	calls := 0
	sc.marshalizer = &marshallerMock.MarshalizerStub{
		UnmarshalCalled: func(interface{}, []byte) error { calls++; return offline },
	}
	// The trusted decoder service fails before any result is available;
	// no transaction, payment, result payload or positive owner is supplied.
	err = sc.publishNativeDestinationSettlement(nil, nil, nil, nil, nil, 0, 0)
	require.ErrorIs(t, err, vm.ErrDRWAExecution)
	require.Equal(t, 1, calls)
}

func TestQualFresh19UninstalledOriginalOwner(t *testing.T) {
	args := createMockSmartContractProcessorArguments()
	fresh19ExpectNoOwnerEffects(t, &args)
	sc, err := NewSmartContractProcessorV2(args)
	require.NoError(t, err)
	// No operation or authority is supplied to the uninstalled interface
	// (SP2-44/50 receiving rows).
	require.False(t, sc.SelectDRWADirectHolderOriginal(nil))
	code, err := sc.ExecuteDRWADirectHolderOriginal(nil, nil, nil, nil)
	require.Equal(t, vmcommon.ExecutionFailed, code)
	require.ErrorIs(t, err, vm.ErrDRWAExecution)
	code, err = sc.ExecuteDRWANativeDestinationOriginal(nil, nil, nil)
	require.Equal(t, vmcommon.ExecutionFailed, code)
	require.ErrorIs(t, err, vm.ErrDRWAExecution)
	output, err := sc.resolveDRWADirectHolderOriginal(nil, nil, nil)
	require.Nil(t, output)
	require.ErrorIs(t, err, vm.ErrDRWAExecution)
	require.ErrorIs(t, sc.verifyLocalDRWAOriginalCompletion(nil, nil, nil, nil, nil, nil), vm.ErrDRWAExecution)
}

// Same detached constructor shape as the existing ordinary test: the source
// bytes are unchanged, only the dependency is unavailable.
func TestQualFresh19SettlementConstructorServiceUnavailable(t *testing.T) {
	sc := sp280AccountingProcessor(t)
	tx := &transaction.Transaction{SndAddr: bytes.Repeat([]byte{1}, 32), RcvAddr: bytes.Repeat([]byte{2}, 32),
		Value: big.NewInt(0), Nonce: 7, GasLimit: 100, GasPrice: 5}
	hash, err := core.CalculateHash(sc.marshalizer, sc.hasher, tx)
	require.NoError(t, err)
	ordinary := &vmcommon.VMOutput{ReturnCode: vmcommon.Ok, GasRemaining: 20}
	// Absent VM output is an unavailable trusted dependency; nothing is
	// constructed or published.
	absent, err := sc.nativeDestinationSettlementBaseline(tx, hash, nil, 11)
	require.ErrorIs(t, err, vm.ErrDRWAExecution)
	require.Nil(t, absent)
	calls := 0
	sc.marshalizer = &marshallerMock.MarshalizerStub{MarshalCalled: func(got interface{}) ([]byte, error) {
		calls++
		require.Same(t, tx, got)
		return nil, errors.New("test-only serializer unavailable")
	}}
	result, err := sc.nativeDestinationSettlementBaseline(tx, hash, ordinary, 11)
	require.ErrorIs(t, err, vm.ErrDRWAExecution)
	require.Nil(t, result)
	require.Equal(t, 1, calls)
}

// Ordinary native refund readback with the account service interrupted.
// No regulated effect, native source authority or positive admission.
func TestQualFresh19RefundReadbackServiceUnavailable(t *testing.T) {
	sc := sp280AccountingProcessor(t)
	tx := &transaction.Transaction{SndAddr: bytes.Repeat([]byte{2}, 32), RcvAddr: bytes.Repeat([]byte{4}, 32), Value: big.NewInt(0), GasLimit: 100, GasPrice: 2}
	hash, err := core.CalculateHash(sc.marshalizer, sc.hasher, tx)
	require.NoError(t, err)
	db := qualPartialsR01Accounts(t)
	sc.accounts = db
	account, err := db.LoadAccount(tx.SndAddr)
	require.NoError(t, err)
	user := account.(state.UserAccountHandler)
	require.NoError(t, user.AddToBalance(big.NewInt(100)))
	require.NoError(t, db.SaveAccount(user))
	_, err = db.Commit()
	require.NoError(t, err)
	before := new(big.Int).Set(user.GetBalance())
	out := &vmcommon.VMOutput{ReturnCode: vmcommon.Ok, GasRemaining: 20}
	_, sender, relayer, err := sc.createSCRForSenderAndRelayerAndRefundGas(&outputDataFromCall{
		vmInput: &vmcommon.VMInput{CallType: vmData.DirectCall}, vmOutput: out, tx: tx, txHash: hash, acntSnd: user,
	})
	require.NoError(t, err)
	require.Nil(t, relayer)
	actual, err := db.GetExistingAccount(tx.SndAddr)
	require.NoError(t, err)
	balance := new(big.Int).Set(actual.(state.UserAccountHandler).GetBalance())
	offline := errors.New("test-only account read unavailable")
	calls := 0
	sc.accounts = &stateMock.AccountsStub{GetExistingAccountCalled: func(got []byte) (vmcommon.AccountHandler, error) {
		calls++
		require.Equal(t, tx.SndAddr, got)
		return nil, offline
	}, SaveAccountCalled: func(vmcommon.AccountHandler) error { t.Fatal("readback wrote state"); return nil }}
	err = sc.verifyNativeLocalRefund(tx, hash, out, []data.TransactionHandler{sender}, before)
	require.ErrorIs(t, err, vm.ErrDRWAExecution)
	require.ErrorIs(t, err, offline)
	require.Equal(t, 1, calls)
	actual, err = db.GetExistingAccount(tx.SndAddr)
	require.NoError(t, err)
	require.Equal(t, balance, actual.(state.UserAccountHandler).GetBalance())
}

// TEST ONLY installed interface marker; no actual authority, selection or
// operation. Any attempt to call an owner operation is a failing test.
type fresh19CounterOwnerMarker struct {
	scrCommon.DRWADirectHolderOwner
}

func (o *fresh19CounterOwnerMarker) IsInterfaceNil() bool { return o == nil }

type fresh19CounterUnavailable struct {
	process.BlockChainHookHandler
	err   error
	calls int
}

func (h *fresh19CounterUnavailable) CheckDRWADirectHolderBuiltinCounters(_ *vmcommon.ContractCallInput) error {
	h.calls++
	return h.err
}
func (h *fresh19CounterUnavailable) CheckDRWAInitialSupplyBuiltinCounters(_ *vmcommon.ContractCallInput) error {
	h.calls++
	return h.err
}

// An unavailable trusted resource-counter interface refuses before the
// downstream SP2-44/50 owner or resource supplier is reached. The neutral
// in-memory call contains no signed original or transaction payload.
func TestQualFresh19NativeCounterServiceUnavailable(t *testing.T) {
	args := createMockSmartContractProcessorArguments()
	fresh19ExpectNoOwnerEffects(t, &args)
	args.DRWADirectHolderOwner = &fresh19CounterOwnerMarker{}
	sc, err := NewSmartContractProcessorV2(args)
	require.NoError(t, err)
	cause := errors.New("test-only counter service unavailable")
	fatal := errors.Join(vm.ErrDRWAExecution, cause)
	for _, fn := range []string{"", "DRWASupplyChange"} {
		t.Run(fn, func(t *testing.T) {
			hook := &fresh19CounterUnavailable{err: fatal}
			sc.blockChainHook = hook
			input := &vmcommon.ContractCallInput{Function: fn}
			// Presence only. No actual original authentication or authority.
			output, err := sc.resolveDRWADirectHolderOriginal(&transaction.Transaction{}, input, []*nativeTx.LeaseOriginalAuthentication{{}})
			require.Nil(t, output)
			require.Same(t, fatal, err)
			require.ErrorIs(t, err, cause)
			require.Equal(t, 1, hook.calls)
		})
	}
}
