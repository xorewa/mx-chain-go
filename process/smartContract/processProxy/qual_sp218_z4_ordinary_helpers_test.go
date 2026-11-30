package processProxy

import (
	"testing"

	epochNotifierMock "github.com/multiversx/mx-chain-go/testscommon/epochNotifier"
	"github.com/stretchr/testify/require"
)

func TestQualSP218Z4OrdinaryTestProxyConstruction(t *testing.T) {
	p, err := NewTestSmartContractProcessorProxy(createMockSmartContractProcessorArguments(), &epochNotifierMock.EpochNotifierStub{})
	require.NoError(t, err)
	require.False(t, p.IsInterfaceNil())
	require.Len(t, p.testProcessorsCache, 2)
	require.NotNil(t, p.testProcessorsCache[procV1])
	require.NotNil(t, p.testProcessorsCache[procV2])
}
