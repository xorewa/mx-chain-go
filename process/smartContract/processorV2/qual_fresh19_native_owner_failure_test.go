package processorV2

import (
	"errors"
	"math/big"
	"testing"

	"github.com/multiversx/mx-chain-core-go/core"
	"github.com/multiversx/mx-chain-core-go/data"
	"github.com/multiversx/mx-chain-core-go/data/smartContractResult"
	"github.com/multiversx/mx-chain-core-go/data/transaction"
	"github.com/multiversx/mx-chain-core-go/marshal"
	"github.com/multiversx/mx-chain-go/process/mock"
	"github.com/multiversx/mx-chain-go/process/smartContract/scrCommon"
	nativeTx "github.com/multiversx/mx-chain-go/process/transaction"
	"github.com/multiversx/mx-chain-go/testscommon"
	stateMock "github.com/multiversx/mx-chain-go/testscommon/state"
	"github.com/multiversx/mx-chain-go/vm"
	vmcommon "github.com/multiversx/mx-chain-vm-common-go"
	"github.com/stretchr/testify/require"
)

type fresh19FailureMarshalizer struct {
	marshal.Marshalizer
	fail func(interface{}) ([]byte, error)
}

func (m *fresh19FailureMarshalizer) Marshal(value interface{}) ([]byte, error) {
	return m.fail(value)
}

// TEST ONLY supplier for the later SP2-44/50 native value-owner interface.
// It supplies a decision at the trusted interface, never a transaction authority.
type fresh19IncomingOwner struct {
	scrCommon.DRWADirectHolderOwner
	check func(*smartContractResult.SmartContractResult, []byte) (bool, error)
}

func (o *fresh19IncomingOwner) IsInterfaceNil() bool { return o == nil }

func (o *fresh19IncomingOwner) CheckIncomingValueSCR(result *smartContractResult.SmartContractResult, hash []byte) (bool, error) {
	return o.check(result, hash)
}

func fresh19ObserveFailureEffects(args *scrCommon.ArgsNewSmartContractProcessor) *[]string {
	var effects []string
	record := func(name string) { effects = append(effects, name) }
	args.AccountsDB = &stateMock.AccountsStub{
		LoadAccountCalled:        func([]byte) (vmcommon.AccountHandler, error) { record("account load"); return nil, nil },
		GetExistingAccountCalled: func([]byte) (vmcommon.AccountHandler, error) { record("account lookup"); return nil, nil },
		SaveAccountCalled:        func(vmcommon.AccountHandler) error { record("account write"); return nil },
		RevertToSnapshotCalled:   func(int) error { record("ordinary rollback"); return nil },
	}
	args.VmContainer = &mock.VMContainerMock{GetCalled: func([]byte) (vmcommon.VMExecutionHandler, error) {
		record("VM lookup")
		return nil, nil
	}}
	args.BlockChainHook = &testscommon.BlockChainHookStub{
		ProcessBuiltInFunctionCalled: func(*vmcommon.ContractCallInput) (*vmcommon.VMOutput, error) {
			record("built-in execution")
			return nil, nil
		},
	}
	forward := &mock.IntermediateTransactionHandlerMock{AddIntermediateTransactionsCalled: func([]data.TransactionHandler, []byte) error {
		record("forward")
		return nil
	}}
	args.ScrForwarder, args.BadTxForwarder = forward, forward
	args.TxFeeHandler = &mock.FeeAccumulatorStub{ProcessTransactionFeeCalled: func(*big.Int, *big.Int, []byte) { record("fee") }}
	args.TxLogsProcessor = &mock.TxLogsProcessorStub{SaveLogCalled: func([]byte, data.TransactionHandler, []*vmcommon.LogEntry) error {
		record("log")
		return nil
	}}
	return &effects
}

func TestQualFresh19NativeBuiltInPreservesTrustedFailure(t *testing.T) {
	args := createMockSmartContractProcessorArguments()
	effects := fresh19ObserveFailureEffects(&args)
	sc, err := NewSmartContractProcessorV2(args)
	require.NoError(t, err)

	cause := errors.New("test-only dependency unavailable")
	injected := errors.Join(vm.ErrDRWAExecution, cause)
	tx := &transaction.Transaction{Value: big.NewInt(0)}
	calls := 0
	sc.marshalizer = &fresh19FailureMarshalizer{Marshalizer: args.Marshalizer, fail: func(value interface{}) ([]byte, error) {
		calls++
		require.Same(t, tx, value)
		return nil, injected
	}}
	// TEST ONLY presence marker, receiving row SP2-22/23. No authentication,
	// payload, accounts or positive native operation is supplied.
	code, err := sc.doExecuteBuiltInFunction(tx, nil, nil, &nativeTx.LeaseOriginalAuthentication{})
	require.Equal(t, 1, calls)
	require.Equal(t, vmcommon.ExecutionFailed, code)
	require.Same(t, injected, err)
	require.ErrorIs(t, err, cause)
	require.ErrorIs(t, err, vm.ErrDRWAExecution)
	require.Empty(t, *effects)
}

func TestQualFresh19IncomingOwnerFailureIsolation(t *testing.T) {
	cause := errors.New("test-only owner unavailable")
	for _, tc := range []struct {
		name       string
		ownerError error
		want       error
	}{
		{"explicit_owner_failure", errors.Join(vm.ErrDRWAExecution, cause), nil},
		{"missing_owner_result", nil, vm.ErrDRWAExecution},
	} {
		t.Run(tc.name, func(t *testing.T) {
			args := createMockSmartContractProcessorArguments()
			effects := fresh19ObserveFailureEffects(&args)
			result := &smartContractResult.SmartContractResult{Value: big.NewInt(0)}
			hash, err := core.CalculateHash(args.Marshalizer, args.Hasher, result)
			require.NoError(t, err)
			calls := 0
			args.DRWADirectHolderOwner = &fresh19IncomingOwner{check: func(got *smartContractResult.SmartContractResult, gotHash []byte) (bool, error) {
				calls++
				require.Same(t, result, got)
				require.Equal(t, hash, gotHash)
				return true, tc.ownerError
			}}
			sc, err := NewSmartContractProcessorV2(args)
			require.NoError(t, err)
			code, err := sc.ProcessSmartContractResult(result)
			require.Equal(t, 1, calls)
			require.Equal(t, vmcommon.ExecutionFailed, code)
			if tc.ownerError != nil {
				require.Same(t, tc.ownerError, err)
				require.ErrorIs(t, err, cause)
			} else {
				require.ErrorIs(t, err, tc.want)
			}
			require.Empty(t, *effects)
		})
	}
}
