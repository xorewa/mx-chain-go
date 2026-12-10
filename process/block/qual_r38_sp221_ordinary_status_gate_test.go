package block

import (
	"testing"

	"github.com/multiversx/mx-chain-go/process"
	"github.com/multiversx/mx-chain-go/process/mock"
	"github.com/multiversx/mx-chain-go/state"
	stateMock "github.com/multiversx/mx-chain-go/testscommon/state"
	vmcommon "github.com/multiversx/mx-chain-vm-common-go"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// The status methods are optional extensions, not native account operations.
// Ordinary construction/execution must not consult them.
type r38OrdinaryStatusCounter struct {
	*stateMock.AccountsStub
	policyReads, statusReads int
}

func (s *r38OrdinaryStatusCounter) RollbackFailureEnforced() bool {
	s.policyReads++
	return false
}

func (s *r38OrdinaryStatusCounter) RollbackFailure() error {
	s.statusReads++
	return nil
}

func TestQualR38SP221OrdinaryStatusGate(t *testing.T) {
	user := &r38OrdinaryStatusCounter{AccountsStub: &stateMock.AccountsStub{}}
	peer := &r38OrdinaryStatusCounter{AccountsStub: &stateMock.AccountsStub{}}
	stores := map[state.AccountsDbIdentifier]state.AccountsAdapter{state.UserAccountsState: user, state.PeerAccountsState: peer}
	t.Run("construction", func(t *testing.T) {
		require.False(t, drwaStateOwnerRequiresExclusion(ArgBaseProcessor{AccountsDB: stores}))
		assert.Zero(t, user.policyReads)
		assert.Zero(t, peer.policyReads)
	})
	vmReads := 0
	bp := &baseProcessor{
		accountsDB: stores,
		vmContainer: &mock.VMContainerMock{GetCalled: func([]byte) (vmcommon.VMExecutionHandler, error) {
			vmReads++
			return &mock.VMExecutionHandlerStub{}, nil
		}},
	}
	for _, item := range []struct {
		name  string
		check func() error
	}{
		{"entry", bp.drwaEntryExecutionError},
		{"owned", bp.drwaOwnedExecutionError},
		{"internal", bp.drwaExecutionError},
		{"account_status", bp.accountsRollbackFailure},
		{"block_status", bp.blockRollbackError},
	} {
		t.Run(item.name, func(t *testing.T) {
			user.statusReads, peer.statusReads, vmReads = 0, 0, 0
			require.NoError(t, item.check())
			assert.Zero(t, user.statusReads)
			assert.Zero(t, peer.statusReads)
			assert.Zero(t, vmReads)
		})
	}
	t.Run("enforcing_configuration_control", func(t *testing.T) {
		require.True(t, drwaStateOwnerRequiresExclusion(ArgBaseProcessor{DRWARollbackEnforced: true, AccountsDB: stores}))
		require.Zero(t, user.policyReads)
		require.Zero(t, peer.policyReads)
		bp.drwaStateOwnerExclusive = true
		defer func() { bp.drwaStateOwnerExclusive = false }()
		for _, call := range []func() error{bp.drwaEntryExecutionError, bp.drwaOwnedExecutionError, bp.drwaExecutionError} {
			user.statusReads, peer.statusReads, vmReads = 0, 0, 0
			require.NoError(t, call())
			require.Equal(t, 1, user.statusReads)
			require.Equal(t, 1, peer.statusReads)
			require.Equal(t, 1, vmReads)
		}
	})
	t.Run("native_cleanup", func(t *testing.T) {
		w := newClosingRollbackWorld(nil, nil)
		vmReads = 0
		w.bp.vmContainer = bp.vmContainer
		require.Same(t, process.ErrTimeIsOut, w.bp.finishBlockFailure(process.ErrTimeIsOut, process.ErrTimeIsOut))
		require.Equal(t, map[state.AccountsDbIdentifier]int{state.UserAccountsState: 1, state.PeerAccountsState: 1}, w.reverted)
		require.Zero(t, vmReads)
	})
	t.Run("native_revert", func(t *testing.T) {
		w := newClosingRollbackWorld(nil, nil)
		vmReads = 0
		w.bp.vmContainer = bp.vmContainer
		require.NoError(t, w.bp.revertBlockProposalState())
		require.Equal(t, map[state.AccountsDbIdentifier]int{state.UserAccountsState: 1, state.PeerAccountsState: 1}, w.reverted)
		assert.Zero(t, vmReads)
	})
}
