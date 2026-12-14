package processorV2

import (
	"testing"

	"github.com/multiversx/mx-chain-go/process/mock"
	"github.com/multiversx/mx-chain-go/testscommon/state"
	"github.com/multiversx/mx-chain-go/vm"
	vmcommon "github.com/multiversx/mx-chain-vm-common-go"
	"github.com/stretchr/testify/require"
)

func TestQualX45OrdinaryAccountDeletionIgnoresUnavailableDRWAGuard(t *testing.T) {
	address := []byte("ordinary account")
	removed := 0
	accounts := &state.AccountsStub{
		LoadAccountCalled: func(got []byte) (vmcommon.AccountHandler, error) {
			require.Equal(t, address, got)
			return createAccount(got), nil
		},
		RemoveAccountCalled: func(got []byte) error {
			require.Equal(t, address, got)
			removed++
			return nil
		},
	}
	shards := mock.NewMultiShardsCoordinatorMock(2)
	shards.ComputeIdCalled = func([]byte) uint32 { return shards.SelfId() }
	guard := &qualD18DenyDeletion{err: vm.ErrDRWAExecution}
	sc := &scProcessor{accounts: accounts, shardCoordinator: shards, drwaAccountDeletionGuard: guard}
	require.NoError(t, sc.deleteAccounts([][]byte{address}))
	require.Equal(t, 1, removed)
	require.Zero(t, guard.calls)
}
