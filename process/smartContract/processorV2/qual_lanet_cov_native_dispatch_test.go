package processorV2

import (
	"bytes"
	"errors"
	"math/big"
	"testing"

	"github.com/multiversx/mx-chain-core-go/core"
	"github.com/multiversx/mx-chain-core-go/data"
	"github.com/multiversx/mx-chain-core-go/data/transaction"
	"github.com/multiversx/mx-chain-go/process"
	"github.com/multiversx/mx-chain-go/process/mock"
	"github.com/multiversx/mx-chain-go/state"
	"github.com/multiversx/mx-chain-go/testscommon"
	stateMock "github.com/multiversx/mx-chain-go/testscommon/state"
	"github.com/multiversx/mx-chain-go/vm"
	vmcommon "github.com/multiversx/mx-chain-vm-common-go"
	"github.com/stretchr/testify/require"
)

// Lane T coverage (Contract §6), processor v2 on 7e8b824dd5 (11a2f259ab):
//   - doExecuteSmartContractTransaction's native branch, processV2.go L399–402
//     (Bind) and L480–482 (native Run);
//   - deleteAccounts' guarded closure, processV2.go L2872–2876.
//
// Expected behaviour, fixed first:
//   - With a configured DRWA physical VM, the prepared call input is bound to the
//     handoff before any dispatch (scrCommon DRWANativeCall.Bind). A bind failure
//     refuses the transaction with vm.ErrDRWAExecution and nothing reaches the VM.
//     After a successful bind the prepared input goes to the physical VM's DRWA
//     entry (RunSmartContractCallWithDRWA), never its ordinary entry.
//   - With a deletion guard, the guard receives a frozen copy of the batch, the
//     system account is never removed (ErrNotAllowedToWriteUnderProtectedKey,
//     no RemoveAccount), and an ordinary batch is removed by the native body.

type lanetCovToken struct{}

func (*lanetCovToken) IsInterfaceNil() bool { return false }

type lanetCovPhysical struct {
	*mock.VMExecutionHandlerStub
	bindErr  error
	bound    *vmcommon.ContractCallInput
	ran      *vmcommon.ContractCallInput
	ordinary int
	output   *vmcommon.VMOutput
}

func (p *lanetCovPhysical) DRWANativeCallConfigured() bool { return true }
func (p *lanetCovPhysical) WithDRWANativeCall(_ data.TransactionHandler, _ any, _ state.AccountsAdapter,
	run func(vm.DRWANativeCallHandoff) (vmcommon.ReturnCode, error)) (vmcommon.ReturnCode, error) {
	return run(&lanetCovToken{})
}
func (p *lanetCovPhysical) ValidateDRWANativeTransaction(vm.DRWANativeCallHandoff, data.TransactionHandler,
	state.AccountsAdapter, state.UserAccountHandler, state.UserAccountHandler) error {
	return nil
}
func (p *lanetCovPhysical) BindDRWANativeCall(_ vm.DRWANativeCallHandoff, input *vmcommon.ContractCallInput) error {
	p.bound = input
	return p.bindErr
}
func (p *lanetCovPhysical) RunSmartContractCallWithDRWA(input *vmcommon.ContractCallInput, _ vm.DRWANativeCallHandoff) (*vmcommon.VMOutput, error) {
	p.ran = input
	return p.output, nil
}

func lanetCovNativeProcessor(t *testing.T, physical *lanetCovPhysical) (*scProcessor, *transaction.Transaction, state.UserAccountHandler, state.UserAccountHandler) {
	t.Helper()
	physical.VMExecutionHandlerStub = &mock.VMExecutionHandlerStub{
		RunSmartContractCallCalled: func(*vmcommon.ContractCallInput) (*vmcommon.VMOutput, error) {
			physical.ordinary++
			return &vmcommon.VMOutput{ReturnCode: vmcommon.Ok}, nil
		},
	}
	accounts := &stateMock.AccountsStub{}
	arguments := createMockSmartContractProcessorArguments()
	arguments.VmContainer = &mock.VMContainerMock{GetCalled: func([]byte) (vmcommon.VMExecutionHandler, error) { return physical, nil }}
	arguments.ArgsParser = &testscommon.ArgumentParserMock{}
	arguments.AccountsDB = accounts
	sc, err := NewSmartContractProcessorV2(arguments)
	require.NoError(t, err)

	tx := &transaction.Transaction{Nonce: 0, SndAddr: []byte("SRC"), RcvAddr: []byte("DST0000000"), Data: []byte("data"), Value: big.NewInt(0)}
	acntSrc, acntDst := createAccounts(tx)
	accounts.LoadAccountCalled = func([]byte) (vmcommon.AccountHandler, error) { return acntSrc, nil }
	acntDst.SetCode([]byte("code"))
	return sc, tx, acntSrc, acntDst
}

func TestQualLanetCovNativeDispatchBindsBeforeTheDRWAEntry(t *testing.T) {
	t.Run("a bind failure refuses the transaction before any VM entry", func(t *testing.T) {
		physical := &lanetCovPhysical{bindErr: errors.New("lanet-cov: handoff does not bind this input")}
		sc, tx, src, dst := lanetCovNativeProcessor(t, physical)
		code, err := sc.ExecuteSmartContractTransactionWithDRWA(tx, src, dst, nil)
		require.Equal(t, vmcommon.ExecutionFailed, code)
		require.ErrorIs(t, err, vm.ErrDRWAExecution)
		require.NotNil(t, physical.bound, "the prepared input reached the bind")
		require.Nil(t, physical.ran, "no DRWA entry after a failed bind")
		require.Zero(t, physical.ordinary, "no ordinary entry either")
	})
	t.Run("after a bind the prepared input goes to the DRWA entry, never the ordinary one", func(t *testing.T) {
		physical := &lanetCovPhysical{output: &vmcommon.VMOutput{ReturnCode: vmcommon.Ok}}
		sc, tx, src, dst := lanetCovNativeProcessor(t, physical)
		_, err := sc.ExecuteSmartContractTransactionWithDRWA(tx, src, dst, nil)
		require.NoError(t, err)
		require.NotNil(t, physical.bound)
		require.Same(t, physical.bound, physical.ran, "the bound input is the one dispatched")
		require.Zero(t, physical.ordinary)
	})
}

type lanetCovDeletionGuard struct {
	received [][]byte
	calls    int
}

func (g *lanetCovDeletionGuard) WithDRWAAccountDeletion(accounts state.AccountsAdapter, batch [][]byte, run func() error) error {
	g.calls++
	g.received = batch
	return run()
}

func TestQualLanetCovGuardedDeletion(t *testing.T) {
	newProcessor := func(t *testing.T) (*scProcessor, *lanetCovDeletionGuard, *[]string) {
		t.Helper()
		removed := &[]string{}
		db := &stateMock.AccountsStub{
			LoadAccountCalled:   func(a []byte) (vmcommon.AccountHandler, error) { return createAccount(a), nil },
			RemoveAccountCalled: func(a []byte) error { *removed = append(*removed, string(a)); return nil },
		}
		coord := mock.NewMultiShardsCoordinatorMock(2)
		coord.ComputeIdCalled = func([]byte) uint32 { return coord.SelfId() }
		guard := &lanetCovDeletionGuard{}
		args := createMockSmartContractProcessorArguments()
		args.AccountsDB = db
		args.ShardCoordinator = coord
		args.DRWAAccountDeletionGuard = guard
		sc, err := NewSmartContractProcessorV2(args)
		require.NoError(t, err)
		return sc, guard, removed
	}

	t.Run("an ordinary batch is removed without the DRWA guard", func(t *testing.T) {
		sc, guard, removed := newProcessor(t)
		batch := [][]byte{[]byte("ordinary-a"), []byte("ordinary-b")}
		require.NoError(t, sc.deleteAccounts(batch))
		require.Zero(t, guard.calls)
		require.Equal(t, []string{"ordinary-a", "ordinary-b"}, *removed)
		require.Nil(t, guard.received)
	})
	t.Run("a batch naming the system account is refused and removes nothing", func(t *testing.T) {
		sc, guard, removed := newProcessor(t)
		batch := [][]byte{[]byte("ordinary-a"), bytes.Clone(core.SystemAccountAddress)}
		err := sc.deleteAccounts(batch)
		require.ErrorIs(t, err, process.ErrNotAllowedToWriteUnderProtectedKey)
		require.Equal(t, 1, guard.calls)
		require.Empty(t, *removed)
		require.Equal(t, batch, guard.received)
		batch[0][0] = 'X'
		require.Equal(t, []byte("ordinary-a"), guard.received[0], "the protected guard holds a copy, not the caller's slices")
	})
}
