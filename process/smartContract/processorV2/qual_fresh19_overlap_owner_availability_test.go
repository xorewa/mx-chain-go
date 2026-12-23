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
	"github.com/multiversx/mx-chain-core-go/marshal"
	"github.com/multiversx/mx-chain-go/process"
	"github.com/multiversx/mx-chain-go/process/mock"
	"github.com/multiversx/mx-chain-go/process/smartContract/scrCommon"
	nativeTx "github.com/multiversx/mx-chain-go/process/transaction"
	"github.com/multiversx/mx-chain-go/sharding"
	"github.com/multiversx/mx-chain-go/state"
	"github.com/multiversx/mx-chain-go/testscommon"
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
		{"explicit service error", vm.DRWAConfigFault("settlement service unavailable", offline)},
		{"service produced no result", nil},
	} {
		t.Run(tc.name, func(t *testing.T) {
			owner := &fresh19UnavailableSettlement{err: tc.failure}
			code, err := sc.executeNativeDestinationSettlement(owner, nil, nil, nil, 0)
			require.Equal(t, vmcommon.ExecutionFailed, code)
			require.ErrorIs(t, err, vm.ErrDRWAExecution)
			if tc.failure != nil {
				require.ErrorIs(t, err, offline)
			}
			require.Equal(t, vm.DRWANodeLocal, vm.ClassOfDRWAError(err))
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
	serializerUnavailable := errors.New("test-only serializer unavailable")
	sc.marshalizer = &marshallerMock.MarshalizerStub{MarshalCalled: func(got interface{}) ([]byte, error) {
		calls++
		require.Same(t, tx, got)
		return nil, vm.DRWAConfigFault("native result serializer unavailable", serializerUnavailable)
	}}
	result, err := sc.nativeDestinationSettlementBaseline(tx, hash, ordinary, 11)
	require.ErrorIs(t, err, vm.ErrDRWAExecution)
	require.ErrorIs(t, err, serializerUnavailable)
	require.Equal(t, vm.DRWANodeLocal, vm.ClassOfDRWAError(err))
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

// TEST ONLY SP2-45/46/47 callback supplier with unavailable VM output. It
// requests no actual admission or settlement publication.
type fresh19IncompleteSettlementOwner struct {
	test  *testing.T
	phase string
}

func (s *fresh19IncompleteSettlementOwner) ExecuteDestinationSettlement(_ *transaction.Transaction, _ []byte, _ *vmcommon.ContractCallInput, _ uint64,
	construct func(*vmcommon.VMOutput, uint64) (*smartContractResult.SmartContractResult, error),
	publish func(*vmcommon.VMOutput, *smartContractResult.SmartContractResult, uint64, uint32) error) (*vmcommon.VMOutput, error) {
	if s.phase == "construct" {
		result, err := construct(nil, 0)
		require.Nil(s.test, result)
		require.ErrorIs(s.test, err, vm.ErrDRWAExecution)
		return nil, err
	}
	err := publish(nil, nil, 0, 0)
	require.ErrorIs(s.test, err, vm.ErrDRWAExecution)
	return nil, err
}

func TestQualFresh19SettlementCallbacksRequireAvailableOwnerOutput(t *testing.T) {
	for _, phase := range []string{"construct", "publish"} {
		t.Run(phase, func(t *testing.T) {
			args := createMockSmartContractProcessorArguments()
			fresh19ExpectNoOwnerEffects(t, &args)
			sc, err := NewSmartContractProcessorV2(args)
			require.NoError(t, err)
			code, err := sc.executeNativeDestinationSettlement(&fresh19IncompleteSettlementOwner{test: t, phase: phase}, nil, nil, nil, 0)
			require.Equal(t, vmcommon.ExecutionFailed, code)
			require.ErrorIs(t, err, vm.ErrDRWAExecution)
		})
	}
}

func TestQualFresh19DecodedBaselineCannotPublishWithoutTransaction(t *testing.T) {
	args := createMockSmartContractProcessorArguments()
	fresh19ExpectNoOwnerEffects(t, &args)
	sc, err := NewSmartContractProcessorV2(args)
	require.NoError(t, err)
	// Ordinary codec round-trip only, not a selected result or proof.
	raw, err := sc.marshalizer.Marshal(&smartContractResult.SmartContractResult{Value: big.NewInt(0)})
	require.NoError(t, err)
	err = sc.publishNativeDestinationSettlement(nil, nil, nil, raw, nil, 0, 0)
	require.ErrorIs(t, err, vm.ErrDRWAExecution)
}

func TestQualFresh19NativeCounterServiceOrdinaryRefusal(t *testing.T) {
	args := createMockSmartContractProcessorArguments()
	fresh19ExpectNoOwnerEffects(t, &args)
	args.DRWADirectHolderOwner = &fresh19CounterOwnerMarker{}
	sc, err := NewSmartContractProcessorV2(args)
	require.NoError(t, err)
	ordinary := errors.New("test-only counter owner refused")
	hook := &fresh19CounterUnavailable{err: ordinary}
	sc.blockChainHook = hook
	// Presence-only marker; no signed original or operation is supplied.
	output, err := sc.resolveDRWADirectHolderOriginal(&transaction.Transaction{}, &vmcommon.ContractCallInput{}, []*nativeTx.LeaseOriginalAuthentication{{}})
	require.NoError(t, err)
	require.NotNil(t, output)
	require.Equal(t, vmcommon.UserError, output.ReturnCode)
	require.Empty(t, output.OutputAccounts)
	require.Empty(t, output.DeletedAccounts)
	require.Equal(t, 1, hook.calls)
}

func TestQualFresh19DestinationInputServiceUnavailable(t *testing.T) {
	args := createMockSmartContractProcessorArguments()
	fresh19ExpectNoOwnerEffects(t, &args)
	args.DRWADirectHolderOwner = &fresh19CounterOwnerMarker{}
	coord, err := sharding.NewMultiShardCoordinator(2, 0)
	require.NoError(t, err)
	args.ShardCoordinator = coord
	offline := errors.New("test-only native input parser unavailable")
	calls := 0
	args.ArgsParser = &testscommon.ArgumentParserMock{ParseCallDataCalled: func(string) (string, [][]byte, error) {
		calls++
		return "", nil, offline
	}}
	sc, err := NewSmartContractProcessorV2(args)
	require.NoError(t, err)
	// Ordinary coordinates and neutral descriptor only; the unavailable
	// parser fails before the downstream SP2-45/46 recipient owner.
	tx := &transaction.Transaction{SndAddr: bytes.Repeat([]byte{1}, 32), RcvAddr: bytes.Repeat([]byte{2}, 32), Value: big.NewInt(0)}
	require.False(t, sc.isSelfShard(tx.SndAddr))
	require.True(t, sc.isSelfShard(tx.RcvAddr))
	code, err := sc.ExecuteDRWANativeDestinationOriginal(tx, createAccount(tx.RcvAddr), nil)
	require.Equal(t, vmcommon.ExecutionFailed, code)
	require.ErrorIs(t, err, vm.ErrDRWAExecution)
	require.ErrorIs(t, err, offline)
	require.Equal(t, 1, calls)
}

func TestQualFresh19NativeCounterInterfaceAbsent(t *testing.T) {
	args := createMockSmartContractProcessorArguments()
	fresh19ExpectNoOwnerEffects(t, &args)
	args.DRWADirectHolderOwner = &fresh19CounterOwnerMarker{}
	sc, err := NewSmartContractProcessorV2(args)
	require.NoError(t, err)
	// The ordinary hook stub has no installed native counter supplier.
	for _, fn := range []string{"", "DRWASupplyChange"} {
		output, err := sc.resolveDRWADirectHolderOriginal(&transaction.Transaction{}, &vmcommon.ContractCallInput{Function: fn}, []*nativeTx.LeaseOriginalAuthentication{{}})
		require.Nil(t, output)
		require.ErrorIs(t, err, vm.ErrDRWAExecution)
	}
	output, err := sc.resolveDRWADirectHolderOriginal(&transaction.Transaction{}, nil, []*nativeTx.LeaseOriginalAuthentication{{}})
	require.Nil(t, output)
	require.ErrorIs(t, err, vm.ErrDRWAExecution)
}

// TEST ONLY downstream SP2-44/50 owner. No operation is ever performed,
// and the original authentication marker supplies no authority.
type fresh19RefusingOriginalOwner struct {
	fresh19CounterOwnerMarker
	err   error
	calls int
}

func (o *fresh19RefusingOriginalOwner) ExecuteOriginal(_ *transaction.Transaction, _ *nativeTx.LeaseOriginalAuthentication, _ *vmcommon.ContractCallInput) (*vmcommon.VMOutput, error) {
	o.calls++
	return nil, o.err
}

func TestQualFresh19TrustedOriginalOwnerRefusalClasses(t *testing.T) {
	cause := errors.New("test-only execution dependency unavailable")
	fatal := errors.Join(vm.ErrDRWAExecution, cause)
	for _, tc := range []struct {
		name     string
		err      error
		business bool
	}{
		{"business refusal", vm.ErrDRWADirectHolderRefused, true},
		{"backend failure", fatal, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			args := createMockSmartContractProcessorArguments()
			fresh19ExpectNoOwnerEffects(t, &args)
			owner := &fresh19RefusingOriginalOwner{err: tc.err}
			args.DRWADirectHolderOwner = owner
			sc, err := NewSmartContractProcessorV2(args)
			require.NoError(t, err)
			hook := &fresh19CounterUnavailable{}
			sc.blockChainHook = hook
			output, err := sc.resolveDRWADirectHolderOriginal(&transaction.Transaction{}, &vmcommon.ContractCallInput{}, []*nativeTx.LeaseOriginalAuthentication{{}})
			require.Equal(t, 1, hook.calls)
			require.Equal(t, 1, owner.calls)
			if tc.business {
				require.NoError(t, err)
				require.NotNil(t, output)
				require.Equal(t, vmcommon.UserError, output.ReturnCode)
				require.Empty(t, output.OutputAccounts)
				require.Empty(t, output.DeletedAccounts)
			} else {
				require.Nil(t, output)
				require.Same(t, tc.err, err)
				require.ErrorIs(t, err, cause)
			}
		})
	}
}

// TEST ONLY unavailable SP2-45/46 destination source. Neither result below
// supplies canonical inclusion or a settlement executor.
type fresh19UnavailableDestinationCheck struct {
	fresh19CounterOwnerMarker
	err   error
	calls int
}

func (o *fresh19UnavailableDestinationCheck) CheckDestinationOriginal(_ *transaction.Transaction, _ []byte, _ *vmcommon.ContractCallInput) error {
	o.calls++
	return o.err
}

func TestQualFresh19DestinationCheckWithoutSettlementOwner(t *testing.T) {
	cause := errors.New("test-only destination source unavailable")
	failure := errors.Join(vm.ErrDRWAExecution, cause)
	for _, tc := range []struct {
		name string
		err  error
	}{
		{"source unavailable", failure},
		{"read check alone is not settlement", nil},
	} {
		t.Run(tc.name, func(t *testing.T) {
			args := createMockSmartContractProcessorArguments()
			fresh19ExpectNoOwnerEffects(t, &args)
			coord, err := sharding.NewMultiShardCoordinator(2, 0)
			require.NoError(t, err)
			args.ShardCoordinator = coord
			args.ArgsParser = &testscommon.ArgumentParserMock{ParseCallDataCalled: func(string) (string, [][]byte, error) { return "ordinary", nil, nil }}
			owner := &fresh19UnavailableDestinationCheck{err: tc.err}
			args.DRWADirectHolderOwner = owner
			sc, err := NewSmartContractProcessorV2(args)
			require.NoError(t, err)
			// Neutral ordinary descriptor only, no protected transaction.
			tx := &transaction.Transaction{SndAddr: bytes.Repeat([]byte{1}, 32), RcvAddr: bytes.Repeat([]byte{2}, 32),
				Value: big.NewInt(0), GasLimit: 1000000, GasPrice: 1}
			hash, err := core.CalculateHash(sc.marshalizer, sc.hasher, tx)
			require.NoError(t, err)
			code, err := sc.ExecuteDRWANativeDestinationOriginal(tx, createAccount(tx.RcvAddr), hash)
			require.Equal(t, vmcommon.ExecutionFailed, code)
			require.ErrorIs(t, err, vm.ErrDRWAExecution)
			if tc.err != nil {
				require.Same(t, tc.err, err)
			}
			require.Equal(t, 1, owner.calls)
		})
	}
}

// Detached constructor only: the later SP2-45/46/47 owner is a TEST ONLY
// supplier, does not supply a canonical receipt or publish callback.
type fresh19DetachedConstructorOwner struct {
	t      *testing.T
	output *vmcommon.VMOutput
	want   error
}

func (o *fresh19DetachedConstructorOwner) ExecuteDestinationSettlement(_ *transaction.Transaction, _ []byte, _ *vmcommon.ContractCallInput, _ uint64,
	construct func(*vmcommon.VMOutput, uint64) (*smartContractResult.SmartContractResult, error),
	_ func(*vmcommon.VMOutput, *smartContractResult.SmartContractResult, uint64, uint32) error) (*vmcommon.VMOutput, error) {
	result, err := construct(o.output, 11)
	if o.want != nil {
		require.Nil(o.t, result)
		require.ErrorIs(o.t, err, o.want)
		return nil, err
	}
	require.NoError(o.t, err)
	require.NotNil(o.t, result)
	require.Equal(o.t, uint64(11), result.GasLimit)
	require.Empty(o.t, result.Data)
	require.Zero(o.t, result.Value.Sign())
	// Construction alone is not publication; it cannot be repeated within
	// the same ordinary detached callback. No receipt or authority supplied.
	again, err := construct(o.output, 11)
	require.Nil(o.t, again)
	require.ErrorIs(o.t, err, vm.ErrDRWAExecution)
	return nil, err
}

type fresh19DetachedEncoderFault struct {
	marshal.Marshalizer
	err   error
	calls int
}

func (m *fresh19DetachedEncoderFault) Marshal(obj interface{}) ([]byte, error) {
	m.calls++
	if m.calls == 2 {
		return nil, m.err
	}
	return m.Marshalizer.Marshal(obj)
}

func TestQualFresh19DetachedSettlementConstructorAvailability(t *testing.T) {
	offline := errors.New("test-only detached encoder unavailable")
	for _, unavailable := range []bool{false, true} {
		t.Run(map[bool]string{false: "no repeated construction", true: "encoder unavailable"}[unavailable], func(t *testing.T) {
			sc := sp280AccountingProcessor(t)
			// Ordinary constructor shape already exercised by TestQualF4;
			// there is no source membership, actual effect or admission.
			tx := &transaction.Transaction{SndAddr: bytes.Repeat([]byte{1}, 32), RcvAddr: bytes.Repeat([]byte{2}, 32),
				Value: big.NewInt(0), Nonce: 7, GasLimit: 100, GasPrice: 5}
			hash, err := core.CalculateHash(sc.marshalizer, sc.hasher, tx)
			require.NoError(t, err)
			out := &vmcommon.VMOutput{ReturnCode: vmcommon.Ok}
			owner := &fresh19DetachedConstructorOwner{t: t, output: out}
			var injected *fresh19DetachedEncoderFault
			if unavailable {
				injected = &fresh19DetachedEncoderFault{Marshalizer: sc.marshalizer, err: vm.DRWAConfigFault("detached result encoder unavailable", offline)}
				sc.marshalizer = injected
				owner.want = offline
			}
			code, err := sc.executeNativeDestinationSettlement(owner, tx, hash, nil, 0)
			require.Equal(t, vmcommon.ExecutionFailed, code)
			require.ErrorIs(t, err, vm.ErrDRWAExecution)
			require.Equal(t, vm.DRWANodeLocal, vm.ClassOfDRWAError(err))
			if unavailable {
				require.ErrorIs(t, err, offline)
				require.Equal(t, 2, injected.calls)
			}
		})
	}
}

// TEST ONLY SP2-45/46/47 supplier. Detached ordinary construction is
// available, but the resource owner is absent. There is no actual receipt
// data or publication authority and no positive operation.
type fresh19DetachedNoResourceOwner struct {
	t *testing.T
}

func (o *fresh19DetachedNoResourceOwner) ExecuteDestinationSettlement(_ *transaction.Transaction, _ []byte, _ *vmcommon.ContractCallInput, _ uint64,
	construct func(*vmcommon.VMOutput, uint64) (*smartContractResult.SmartContractResult, error),
	publish func(*vmcommon.VMOutput, *smartContractResult.SmartContractResult, uint64, uint32) error) (*vmcommon.VMOutput, error) {
	output := &vmcommon.VMOutput{ReturnCode: vmcommon.Ok}
	result, err := construct(output, 11)
	require.NoError(o.t, err)
	require.NotNil(o.t, result)
	require.Empty(o.t, result.Data)
	// Absent reservation and allocation: a detached constructor result
	// cannot be published and must not enter the fee/result owners.
	err = publish(output, result, 0, 0)
	require.ErrorIs(o.t, err, vm.ErrDRWAExecution)
	return nil, err
}

func TestQualFresh19DetachedSettlementWithoutResourceOwner(t *testing.T) {
	sc := sp280AccountingProcessor(t)
	tx := &transaction.Transaction{SndAddr: bytes.Repeat([]byte{1}, 32), RcvAddr: bytes.Repeat([]byte{2}, 32),
		Value: big.NewInt(0), Nonce: 7, GasLimit: 100, GasPrice: 5}
	hash, err := core.CalculateHash(sc.marshalizer, sc.hasher, tx)
	require.NoError(t, err)
	code, err := sc.executeNativeDestinationSettlement(&fresh19DetachedNoResourceOwner{t: t}, tx, hash, nil, 0)
	require.Equal(t, vmcommon.ExecutionFailed, code)
	require.ErrorIs(t, err, vm.ErrDRWAExecution)
}
