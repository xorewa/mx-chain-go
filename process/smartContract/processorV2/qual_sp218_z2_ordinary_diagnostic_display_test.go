package processorV2

import (
	"testing"

	"github.com/multiversx/mx-chain-go/testscommon"
	"github.com/stretchr/testify/require"
)

// Test only formatting of a synthetic diagnostic map using an inert getter.
// No counters are applied, no processor is constructed or invoked.
func TestQualSP218Z2OrdinaryDiagnosticDisplay(t *testing.T) {
	labels := map[string]uint64{"zeta": 12, "alpha": 3, "middle": 7}
	display := &scProcessor{
		blockChainHook: &testscommon.BlockChainHookStub{
			GetCounterValuesCalled: func() map[string]uint64 { return labels },
		},
	}
	require.Equal(t, "alpha: 3, middle: 7, zeta: 12", display.getBlockchainHookCountersString())
	require.Equal(t, map[string]uint64{"zeta": 12, "alpha": 3, "middle": 7}, labels)
}
