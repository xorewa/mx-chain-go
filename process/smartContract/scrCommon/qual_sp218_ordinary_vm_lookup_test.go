package scrCommon

import (
	"encoding/hex"
	"testing"

	"github.com/multiversx/mx-chain-go/process/mock"
	vmcommon "github.com/multiversx/mx-chain-vm-common-go"
	"github.com/stretchr/testify/require"
)

// Ordinary VM selection metadata on the upstream's example address, with no VM execution.
func TestQualSP218OrdinaryVMLookup(t *testing.T) {
	address, err := hex.DecodeString("0000000000000000beaf00000000000022cd8429ce92f8973bba2a9fb51e0eb3a1")
	require.NoError(t, err)
	want, err := hex.DecodeString("beaf")
	require.NoError(t, err)
	vm := &mock.VMExecutionHandlerStub{}
	lookups := 0
	container := &mock.VMContainerMock{GetCalled: func(key []byte) (vmcommon.VMExecutionHandler, error) {
		lookups++
		require.Equal(t, want, key)
		return vm, nil
	}}
	got, kind, err := FindVMByScAddress(container, address)
	require.NoError(t, err)
	require.Same(t, vm, got)
	require.Equal(t, want, kind)
	require.Equal(t, 1, lookups)
}
