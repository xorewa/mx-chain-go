package block

import (
	"errors"
	"testing"

	"github.com/multiversx/mx-chain-core-go/data"
	"github.com/multiversx/mx-chain-core-go/data/block"
	"github.com/multiversx/mx-chain-core-go/data/endProcess"
	vmcommon "github.com/multiversx/mx-chain-vm-common-go"
	"github.com/stretchr/testify/require"

	"github.com/multiversx/mx-chain-go/common"
	"github.com/multiversx/mx-chain-go/process"
	processFactory "github.com/multiversx/mx-chain-go/process/factory"
	"github.com/multiversx/mx-chain-go/process/mock"
	"github.com/multiversx/mx-chain-go/state"
	"github.com/multiversx/mx-chain-go/testscommon"
	stateMock "github.com/multiversx/mx-chain-go/testscommon/state"
	"github.com/multiversx/mx-chain-go/vm"
)

// The rollback of a block proposal. On a node whose system VM has the DRWA
// native call configured, every account store of the block must be reset and
// each reset must succeed: anything else is a rollback failure that stays,
// and that asks the node to stop. On any other node the upstream revert runs
// and its result is not inspected, as before.

type closingSystemVM struct {
	vmcommon.VMExecutionHandler
	configured bool
}

func (v *closingSystemVM) DRWANativeCallConfigured() bool { return v.configured }

type closingRollbackWorld struct {
	bp            *baseProcessor
	reverted      map[state.AccountsDbIdentifier]int
	revertErr     map[state.AccountsDbIdentifier]error
	stop          chan endProcess.ArgEndProcess
	header        data.HeaderHandler
	scheduledErr  error
	rolledBack    int
	scheduledInfo int
}

func newClosingRollbackWorld(systemVM vmcommon.VMExecutionHandler, getErr error) *closingRollbackWorld {
	w := &closingRollbackWorld{reverted: map[state.AccountsDbIdentifier]int{}, revertErr: map[state.AccountsDbIdentifier]error{},
		stop: make(chan endProcess.ArgEndProcess, 1), header: &block.Header{}}
	store := func(id state.AccountsDbIdentifier) state.AccountsAdapter {
		return &stateMock.AccountsStub{RevertToSnapshotCalled: func(snapshot int) error {
			w.reverted[id]++
			return w.revertErr[id]
		}}
	}
	w.bp = &baseProcessor{
		accountsDB: map[state.AccountsDbIdentifier]state.AccountsAdapter{
			state.UserAccountsState: store(state.UserAccountsState), state.PeerAccountsState: store(state.PeerAccountsState)},
		blockChain: &testscommon.ChainHandlerStub{
			GetCurrentBlockHeaderCalled:     func() data.HeaderHandler { return w.header },
			GetCurrentBlockHeaderHashCalled: func() []byte { return []byte("hash") },
		},
		scheduledTxsExecutionHandler: &testscommon.ScheduledTxsExecutionStub{
			RollBackToBlockCalled:  func([]byte) error { w.rolledBack++; return w.scheduledErr },
			SetScheduledInfoCalled: func(*process.ScheduledInfo) { w.scheduledInfo++ },
		},
		coreComponents: &mock.CoreComponentsMock{ChanStopNode: w.stop},
	}
	if configured, ok := systemVM.(*closingSystemVM); ok {
		w.bp.drwaStateOwnerExclusive = configured.configured
	}
	if systemVM != nil || getErr != nil {
		w.bp.vmContainer = &mock.VMContainerMock{GetCalled: func(key []byte) (vmcommon.VMExecutionHandler, error) {
			if string(key) != string(processFactory.SystemVirtualMachine) {
				return nil, errors.New("another VM")
			}
			return systemVM, getErr
		}}
	}
	return w
}

func TestQualClosingProposalRollbackOnOrdinaryAndDRWANodes(t *testing.T) {
	failure := errors.New("selected store reset failure")

	// Nodes without the configured native call: the upstream revert, whose
	// store errors are not turned into a rollback failure.
	for label, w := range map[string]*closingRollbackWorld{
		"no VM container":                newClosingRollbackWorld(nil, nil),
		"no system VM in the container":  newClosingRollbackWorld(nil, errors.New("not found")),
		"a system VM without the method": newClosingRollbackWorld(&mock.VMExecutionHandlerStub{}, nil),
		"the native call not configured": newClosingRollbackWorld(&closingSystemVM{configured: false}, nil),
	} {
		w.revertErr[state.UserAccountsState] = failure
		require.NoError(t, w.bp.revertBlockProposalState(), label)
		require.Equal(t, map[state.AccountsDbIdentifier]int{state.UserAccountsState: 1, state.PeerAccountsState: 1}, w.reverted, label)
		require.NoError(t, w.bp.blockRollbackError(), label)
		require.Empty(t, w.stop, label)
	}

	// The configured node: both stores reset, nothing else asked.
	w := newClosingRollbackWorld(&closingSystemVM{configured: true}, nil)
	require.NoError(t, w.bp.revertBlockProposalState())
	require.Equal(t, map[state.AccountsDbIdentifier]int{state.UserAccountsState: 1, state.PeerAccountsState: 1}, w.reverted)
	require.NoError(t, w.bp.blockRollbackError())
	require.Empty(t, w.stop)
	require.Zero(t, w.rolledBack, "a header without scheduled support rolls no scheduled state back")

	for label, arrange := range map[string]func(w *closingRollbackWorld){
		"the reset of the user store fails":      func(w *closingRollbackWorld) { w.revertErr[state.UserAccountsState] = failure },
		"the reset of the validator store fails": func(w *closingRollbackWorld) { w.revertErr[state.PeerAccountsState] = failure },
		"the validator store is missing":         func(w *closingRollbackWorld) { delete(w.bp.accountsDB, state.PeerAccountsState) },
		"the user store is missing":              func(w *closingRollbackWorld) { delete(w.bp.accountsDB, state.UserAccountsState) },
		"another store is in the roster": func(w *closingRollbackWorld) {
			w.bp.accountsDB[state.AccountsDbIdentifier(7)] = &stateMock.AccountsStub{}
		},
		"the scheduled state cannot be rolled back": func(w *closingRollbackWorld) {
			w.header, w.scheduledErr = &block.HeaderV2{Header: &block.Header{}}, failure
		},
	} {
		w = newClosingRollbackWorld(&closingSystemVM{configured: true}, nil)
		arrange(w)
		err := w.bp.revertBlockProposalState()
		require.ErrorIs(t, err, vm.ErrDRWAExecution, label)
		var marked interface{ BlockRollbackFailed() }
		require.ErrorAs(t, err, &marked, label)
		// The failure stays, and the node is asked to stop once.
		require.Equal(t, err, w.bp.blockRollbackError(), label)
		require.Len(t, w.stop, 1, label)
		stop := <-w.stop
		require.Equal(t, common.DRWAExecutionFailure, stop.Reason, label)
		before := len(w.reverted)
		calls := w.reverted[state.UserAccountsState]
		require.Equal(t, err, w.bp.revertBlockProposalState(), label+": the same failure, no second attempt")
		require.Equal(t, err, w.bp.restoreBlockAccounts(), label)
		require.Equal(t, calls, w.reverted[state.UserAccountsState], label)
		require.Len(t, w.reverted, before, label)
		require.Empty(t, w.stop, label+": no second stop request")
	}

	// A scheduled header whose scheduled state rolls back cleanly.
	w = newClosingRollbackWorld(&closingSystemVM{configured: true}, nil)
	w.header = &block.HeaderV2{Header: &block.Header{}}
	require.NoError(t, w.bp.revertBlockProposalState())
	require.Equal(t, 1, w.rolledBack)
	require.Zero(t, w.scheduledInfo)
}
