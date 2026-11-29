package processProxy

import (
	"testing"

	epochNotifierMock "github.com/multiversx/mx-chain-go/testscommon/epochNotifier"
	"github.com/stretchr/testify/require"
)

// Compare ordinary processor construction against the matching upstream build.
// No transaction is passed to the resulting processors.
func TestQualSP218OrdinaryProcessorConstruction(t *testing.T) {
	proxy, err := NewSmartContractProcessorProxy(createMockSmartContractProcessorArguments(), &epochNotifierMock.EpochNotifierStub{})
	require.NoError(t, err)
	require.NotNil(t, proxy)
	require.False(t, proxy.IsInterfaceNil())
	require.NotNil(t, proxy.getProcessor())
	var absent *scProcessorProxy
	require.True(t, absent.IsInterfaceNil())
}
