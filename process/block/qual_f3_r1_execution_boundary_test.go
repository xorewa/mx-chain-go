package block_test

import (
	"errors"
	"testing"
	"time"

	"github.com/multiversx/mx-chain-core-go/data"
	"github.com/multiversx/mx-chain-core-go/data/block"
	"github.com/multiversx/mx-chain-go/common"
	blproc "github.com/multiversx/mx-chain-go/process/block"
	"github.com/multiversx/mx-chain-go/process/mock"
	"github.com/multiversx/mx-chain-go/state"
	"github.com/multiversx/mx-chain-go/testscommon"
	stateMock "github.com/multiversx/mx-chain-go/testscommon/state"
	"github.com/multiversx/mx-chain-go/vm"
	vmcommon "github.com/multiversx/mx-chain-vm-common-go"
	"github.com/stretchr/testify/require"
)

type qualF3ConfiguredVM struct{ *mock.VMExecutionHandlerStub }

func (*qualF3ConfiguredVM) DRWANativeCallConfigured() bool { return true }

// Inject only the classified availability error at the transaction coordinator
// dependency. No proof, transaction payload, or signature is constructed.
func TestQualF3UnavailableSetBlockContainment(t *testing.T) {
	coreComponents, dataComponents, bootstrapComponents, statusComponents := createMockComponentHolders()
	dataComponents.BlockChain = &testscommon.ChainHandlerStub{
		GetLastExecutedBlockHeaderCalled: func() data.HeaderHandler { return &block.MetaBlockV3{} },
		GetLastExecutionResultCalled: func() data.BaseExecutionResultHandler {
			return &block.MetaExecutionResult{ExecutionResult: &block.BaseMetaExecutionResult{}}
		},
	}
	args := createMockMetaArguments(coreComponents, dataComponents, bootstrapComponents, statusComponents)
	args.DRWARollbackEnforced = true
	args.VmContainer = &mock.VMContainerMock{GetCalled: func([]byte) (vmcommon.VMExecutionHandler, error) {
		return &qualF3ConfiguredVM{&mock.VMExecutionHandlerStub{}}, nil
	}}
	// Two explicit account-store doubles: the partial simulated journal is
	// restored only by the actual native failure cleanup.
	journal := map[state.AccountsDbIdentifier]int{state.UserAccountsState: 0, state.PeerAccountsState: 0}
	restored := map[state.AccountsDbIdentifier]int{}
	args.AccountsDB = make(map[state.AccountsDbIdentifier]state.AccountsAdapter)
	for _, id := range []state.AccountsDbIdentifier{state.UserAccountsState, state.PeerAccountsState} {
		id := id
		args.AccountsDB[id] = &stateMock.AccountsStub{
			RootHashCalled:             func() ([]byte, error) { return nil, nil },
			RecreateTrieIfNeededCalled: func(common.RootHashHolder) error { return nil },
			JournalLenCalled:           func() int { return journal[id] },
			RevertToSnapshotCalled:     func(n int) error { require.Zero(t, n); journal[id] = 0; restored[id]++; return nil },
			CommitCalled:               func() ([]byte, error) { t.Fatal("a failed block must not commit"); return nil, nil },
		}
	}
	failure := errors.Join(vm.ErrDRWAExecution, vm.ErrDRWAValidatorSetUnavailable)
	calls, receipts := 0, 0
	args.TxCoordinator = &testscommon.TransactionCoordinatorMock{
		ProcessBlockTransactionCalled: func(data.HeaderHandler, *block.Body, func() time.Duration) error {
			calls++
			journal[state.UserAccountsState] = 1
			journal[state.PeerAccountsState] = 1
			return failure
		},
		CreateReceiptsHashCalled: func() ([]byte, error) { receipts++; return nil, nil },
	}
	mp, err := blproc.NewMetaProcessor(args)
	require.NoError(t, err)
	result, err := mp.ProcessBlockProposal(&block.MetaBlockV3{Nonce: 1}, []byte("unit context"), &block.Body{})
	require.ErrorIs(t, err, vm.ErrDRWAExecution)
	require.ErrorIs(t, err, vm.ErrDRWAValidatorSetUnavailable)
	require.Nil(t, result)
	require.Equal(t, 1, calls)
	require.Zero(t, receipts)
	require.Equal(t, map[state.AccountsDbIdentifier]int{state.UserAccountsState: 0, state.PeerAccountsState: 0}, journal)
	require.Equal(t, map[state.AccountsDbIdentifier]int{state.UserAccountsState: 1, state.PeerAccountsState: 1}, restored)
}
