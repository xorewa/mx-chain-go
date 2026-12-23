package drwa

import (
	"errors"
	"testing"

	"github.com/stretchr/testify/require"

	stateMock "github.com/multiversx/mx-chain-go/testscommon/state"
	"github.com/multiversx/mx-chain-go/vm"
)

func TestY18R59SetupInventoryRetainsFirstRootFault(t *testing.T) {
	cause := errors.New("root storage unavailable")
	fault := vm.DRWALocalRecordFault("test root store", cause)
	reads := 0
	store := &stateMock.AccountsStub{RootHashCalled: func() ([]byte, error) {
		reads++
		return nil, fault
	}}
	inventory := &NativeSetupAdminInventory{shard: &SetupShard{args: ArgsSetupShard{Accounts: store}}}
	err := inventory.Verify([]byte("TOKEN-abcdef"), 3, nil)
	require.Equal(t, 1, reads, "the first native store read must have occurred")
	require.ErrorIs(t, err, cause, "the store cause must reach the first consumer")
	require.Equal(t, vm.DRWANodeLocal, vm.ClassOfDRWAError(err))
}
