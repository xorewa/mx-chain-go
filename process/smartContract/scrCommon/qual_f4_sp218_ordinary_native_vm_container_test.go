package scrCommon

import (
	"testing"

	"github.com/multiversx/mx-chain-go/process/factory/containers"
	"github.com/multiversx/mx-chain-go/process/mock"
	vmcommon "github.com/multiversx/mx-chain-vm-common-go"
	"github.com/stretchr/testify/require"
)

// Native VM-address lookup uses the actual ordinary VM registry. The entries
// are inert metadata fixtures; no VM call is performed.
func TestQualF4SP218OrdinaryNativeVMRegistryLookup(t *testing.T) {
	container := containers.NewVirtualMachinesContainer()
	first, second := &mock.VMExecutionHandlerStub{}, &mock.VMExecutionHandlerStub{}
	kinds := [][]byte{{5, 0}, {5, 1}}
	require.NoError(t, container.AddMultiple(kinds, []vmcommon.VMExecutionHandler{first, second}))
	require.Equal(t, 2, container.Len())
	for i, want := range []*mock.VMExecutionHandlerStub{first, second} {
		addr := make([]byte, 32)
		copy(addr[8:], kinds[i])
		addr[10], addr[31] = 7, byte(i)
		vm, typ, err := FindVMByScAddress(container, addr)
		require.NoError(t, err)
		require.Same(t, want, vm)
		require.Equal(t, kinds[i], typ)
	}
}
