package counters

import (
	"testing"

	"github.com/multiversx/mx-chain-go/testscommon"
	"github.com/multiversx/mx-chain-go/testscommon/enableEpochsHandlerMock"
	"github.com/stretchr/testify/require"
)

func TestQualSP218Z4OrdinaryCounterSnapshot(t *testing.T) {
	c, err := NewUsageCounter(&testscommon.ESDTTransferParserStub{}, enableEpochsHandlerMock.NewEnableEpochsHandlerStub())
	require.NoError(t, err)
	require.False(t, c.IsInterfaceNil())
	c.SetMaximumValues(map[string]uint64{maxBuiltinCalls: 12, maxTransfers: 12, maxTrieReads: 12})
	require.NoError(t, c.ProcessCrtNumberOfTrieReadsCounter())
	require.NoError(t, c.ProcessCrtNumberOfTrieReadsCounter())
	want := map[string]uint64{crtBuiltinCalls: 0, crtTransfers: 0, crtTrieReads: 2}
	require.Equal(t, want, c.GetCounterValues())
	old := c.GetCounterValues()
	c.ResetCounters()
	require.Equal(t, want, old)
	require.Equal(t, map[string]uint64{crtBuiltinCalls: 0, crtTransfers: 0, crtTrieReads: 0}, c.GetCounterValues())
}
