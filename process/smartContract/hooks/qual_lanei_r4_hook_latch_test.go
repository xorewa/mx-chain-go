package hooks_test

import (
	"errors"
	"fmt"
	"testing"

	"github.com/multiversx/mx-chain-core-go/core"
	"github.com/multiversx/mx-chain-core-go/data/block"
	"github.com/multiversx/mx-chain-go/process/mock"
	"github.com/multiversx/mx-chain-go/process/smartContract/hooks"
	stateMock "github.com/multiversx/mx-chain-go/testscommon/state"
	"github.com/multiversx/mx-chain-go/vm"
	vmcommon "github.com/multiversx/mx-chain-vm-common-go"
	vmcommonBuiltins "github.com/multiversx/mx-chain-vm-common-go/builtInFunctions"
	"github.com/stretchr/testify/require"
)

// REVIEW_RECHECK R-4: a node-local or pending DRWA error a hook returns
// inside a contract's built-in call is latched for the transaction, so the
// processor fails the block instead of vm-go making it the contract's own
// failure. Ordinary and deterministic errors never latch; the latch is
// cleared only by the outermost entry and never by ResetCounters.

func laneIEnforcedHook(t *testing.T, admissionErr, nativeErr error) *hooks.BlockChainHookImpl {
	t.Helper()
	var events []string
	args := createMockBlockChainHookArgs()
	container := vmcommonBuiltins.NewBuiltInFunctionContainer()
	require.NoError(t, container.Add("qualProbe", &mock.BuiltInFunctionStub{
		ProcessBuiltinFunctionCalled: func(_, _ vmcommon.UserAccountHandler, _ *vmcommon.ContractCallInput) (*vmcommon.VMOutput, error) {
			if nativeErr != nil {
				return nil, nativeErr
			}
			return &vmcommon.VMOutput{ReturnCode: vmcommon.Ok}, nil
		},
	}))
	args.BuiltInFunctions = container
	args.Accounts = &stateMock.AccountsStub{
		GetExistingAccountCalled: func(address []byte) (vmcommon.AccountHandler, error) {
			return stateMock.NewAccountWrapMock(address), nil
		},
		LoadAccountCalled: func(address []byte) (vmcommon.AccountHandler, error) {
			return stateMock.NewAccountWrapMock(address), nil
		},
		JournalLenCalled:       func() int { return 0 },
		SaveAccountCalled:      func(vmcommon.AccountHandler) error { return nil },
		RevertToSnapshotCalled: func(int) error { return nil },
	}
	args.DRWABuiltInAdmission = &qualSP225HookAdmission{events: &events, err: admissionErr}
	args.DRWABuiltInEnforcedAt = func(uint32, uint64) bool { return true }
	hook, err := hooks.NewBlockChainHookImpl(args)
	require.NoError(t, err)
	require.NoError(t, hook.SetCurrentHeader(&block.Header{Epoch: 12, Round: 440}))
	return hook
}

func TestQualLaneIHookLatchClasses(t *testing.T) {
	missing := core.NewGetNodeFromDBErrWithKey([]byte("TEST ONLY key"), errors.New("TEST ONLY missing node"), "trie")
	call := func() *vmcommon.ContractCallInput {
		return createContractCallInput("qualProbe", []byte("sender"), []byte("destination"))
	}
	for _, tc := range []struct {
		name      string
		admission error
		native    error
		latched   bool
		pending   bool
	}{
		{name: "ordinary call"},
		{name: "deterministic regulated refusal", admission: errors.New("TEST ONLY regulated token operation")},
		{name: "upstream missing trie node in the built-in", native: missing},
		{name: "upstream built-in refusal", native: errors.New("TEST ONLY insufficient funds")},
		{name: "classification unavailable", admission: vm.NewDRWAPublicError("refused", fmt.Errorf("%w: TEST ONLY", vm.ErrDRWAExecution)), latched: true},
		{name: "validator set unavailable", admission: vm.ErrDRWAValidatorSetUnavailable, latched: true},
		{name: "pending admission", admission: vm.DRWAWorkPending(nil), latched: true, pending: true},
		{name: "DRWA built-in node-local", native: fmt.Errorf("%w: TEST ONLY", vm.ErrDRWAExecution), latched: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			hook := laneIEnforcedHook(t, tc.admission, tc.native)
			hook.BeginDRWATransaction()
			_, err := hook.ProcessBuiltInFunction(call())
			if tc.admission != nil {
				require.Same(t, tc.admission, err, "the hook's own answer is unchanged")
			}
			hook.ResetCounters()
			failure := hook.EndDRWATransaction()
			if !tc.latched {
				require.NoError(t, failure)
				return
			}
			require.ErrorIs(t, failure, vm.ErrDRWAExecution, "the failure fails the block")
			if tc.pending {
				require.Equal(t, vm.DRWAPending, vm.ClassOfDRWAError(failure))
			} else {
				require.Equal(t, vm.DRWANodeLocal, vm.ClassOfDRWAError(failure))
			}
			hook.BeginDRWATransaction()
			require.NoError(t, hook.EndDRWATransaction(), "the next transaction starts clear")
		})
	}
}

// L-1: entries nest (a smart contract result that runs a built-in and a
// contract call). Only the outermost entry clears and reads the latch.
func TestQualLaneIHookLatchNesting(t *testing.T) {
	hook := laneIEnforcedHook(t, vm.ErrDRWAValidatorSetUnavailable, nil)
	hook.BeginDRWATransaction()
	hook.BeginDRWATransaction()
	_, err := hook.ProcessBuiltInFunction(createContractCallInput("qualProbe", []byte("sender"), []byte("destination")))
	require.Error(t, err)
	require.NoError(t, hook.EndDRWATransaction(), "an inner entry never reads the latch")
	hook.BeginDRWATransaction()
	require.NoError(t, hook.EndDRWATransaction(), "an inner entry never clears it")
	require.ErrorIs(t, hook.EndDRWATransaction(), vm.ErrDRWAExecution, "the outermost entry fails")

	// A panic in an entry still ends it (the processors defer the end).
	func() {
		defer func() { _ = recover() }()
		hook.BeginDRWATransaction()
		defer func() { _ = hook.EndDRWATransaction() }()
		panic("TEST ONLY")
	}()
	hook.BeginDRWATransaction()
	_, _ = hook.ProcessBuiltInFunction(createContractCallInput("qualProbe", []byte("sender"), []byte("destination")))
	require.Error(t, hook.EndDRWATransaction(), "depth was restored: this is the outermost entry again")
}
