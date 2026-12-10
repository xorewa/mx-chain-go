package block

import (
	"errors"
	"testing"

	"github.com/multiversx/mx-chain-go/process"
	"github.com/multiversx/mx-chain-go/state"
	"github.com/multiversx/mx-chain-go/statusHandler"
	stateMock "github.com/multiversx/mx-chain-go/testscommon/state"
	"github.com/multiversx/mx-chain-go/vm"
	"github.com/stretchr/testify/require"
)

// A labelled unit status source, with no execution or account mutation.
type r38RollbackStatusSource struct {
	*stateMock.AccountsStub
	failure error
}

func (s *r38RollbackStatusSource) RollbackFailure() error { return s.failure }

func TestQualR38SP221NonOwnerStatusRefusal(t *testing.T) {
	status := statusHandler.NewProcessStatusHandler()
	original := errors.New("local status observation")
	source := &r38RollbackStatusSource{
		AccountsStub: &stateMock.AccountsStub{
			RevertToSnapshotCalled: func(int) error {
				t.Fatal("a read-only status check must not call state restoration without the lease")
				return nil
			},
		},
		failure: original,
	}
	owner := &baseProcessor{
		drwaStateOwnerExclusive: true,
		accountsDB:              map[state.AccountsDbIdentifier]state.AccountsAdapter{state.UserAccountsState: source},
		processStatusHandler:    status,
	}
	require.True(t, status.TrySetBusy("unit status lease"))
	err := owner.drwaEntryExecutionError()
	require.ErrorIs(t, err, process.ErrBlockProcessorBusy)
	require.ErrorIs(t, err, vm.ErrDRWAExecution)
	require.ErrorIs(t, err, original)
	require.Same(t, original, source.failure)
	require.False(t, status.TrySetBusy("unit status lease remains held"))
	status.SetIdle()

	source.failure = nil
	require.NoError(t, owner.drwaEntryExecutionError())
	require.True(t, status.TrySetBusy("healthy native lease"))
	status.SetIdle()
}
