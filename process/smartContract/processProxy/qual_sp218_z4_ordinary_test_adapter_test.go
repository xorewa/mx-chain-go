package processProxy

import (
	"testing"

	epochNotifierMock "github.com/multiversx/mx-chain-go/testscommon/epochNotifier"
	"github.com/stretchr/testify/require"
)

func TestQualSP218Z4OrdinaryTestProxyReadback(t *testing.T) {
	p, err := NewTestSmartContractProcessorProxy(createMockSmartContractProcessorArguments(), &epochNotifierMock.EpochNotifierStub{})
	require.NoError(t, err)
	for _, v := range []configuredProcessor{procV1, procV2} {
		if v == procV1 {
			p.setActiveProcessorV1()
		} else {
			p.setActiveProcessorV2()
		}
		require.Same(t, p.testProcessorsCache[v], p.getProcessor())
		require.NoError(t, p.GetCompositeTestError())
		require.Zero(t, p.GetGasRemaining())
		require.Empty(t, p.GetAllSCRs())
		p.CleanGasRefunded()
	}
}
