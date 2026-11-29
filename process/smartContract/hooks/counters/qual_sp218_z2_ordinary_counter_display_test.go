package counters

import (
	"testing"

	"github.com/stretchr/testify/require"
)

// The report is a detached value snapshot, not a resource-control operation.
func TestQualSP218Z2OrdinaryCounterDisplay(t *testing.T) {
	counter := &usageCounter{
		crtNumberOfBuiltInFunctionCalls: 2,
		crtNumberOfTransfers:            3,
		crtNumberOfTrieReads:            5,
	}
	want := map[string]uint64{
		"CrtBuiltInCallsPerTx":      2,
		"CrtNumberOfTransfersPerTx": 3,
		"CrtNumberOfTrieReadsPerTx": 5,
	}
	snapshot := counter.GetCounterValues()
	require.Equal(t, want, snapshot)
	require.Equal(t, want, counter.GetCounterValues())
}
