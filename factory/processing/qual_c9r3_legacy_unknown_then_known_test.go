package processing

import (
	"testing"

	"github.com/multiversx/mx-chain-core-go/data/block"
	"github.com/multiversx/mx-chain-go/dataRetriever"
	"github.com/stretchr/testify/require"
)

// C9 round 3 (audit c13 d7706dd5e33b A4): the legacy journal's counterpart of
// C7's c7-unknown-then-known. An expired window entry meets an unknown
// persisted registry snapshot: the advance step's hold
// (drwaNativeWindowRetention.go advanceNativeWindow, preserveWindow) keeps
// every entry, records no fault and keeps the frontier. Once the snapshot is
// known again, the next advance at the same settled header classifies the
// origin (here the labelled synthetic registry member) and moves the frontier.
func TestQualC9R3LegacyJournalUnknownThenKnown(t *testing.T) {
	n := qualC9R2PersistedNode(t, false)
	source := n.source
	require.Nil(t, source.windowStore, "the legacy journal layout")
	require.NoError(t, source.PinNativeWindowRecord(n.headerUnit, n.origin, n.originHash, n.originRaw, nil, nil))
	require.NoError(t, source.PinNativeWindowRecord(dataRetriever.ProofsUnit, n.origin, n.originHash, n.proof, nil, nil))
	window := [][]byte{source.windowConsumer(n.originHash)}
	for unit := range n.retained() {
		i, found := source.retention.position(unit, n.originHash)
		require.True(t, found)
		require.Equal(t, window, source.retention.entries[i].Consumers)
	}
	resultRaw, err := n.results.Get(n.originHash)
	require.NoError(t, err)
	require.NoError(t, n.results.RemoveFromCurrentEpoch(n.originHash))
	before, err := source.retention.store.Get([]byte(finalityRetentionKey))
	require.NoError(t, err)
	frontier := source.windowFrontier

	stopped := ""
	source.stopNode = func(description string) { stopped = description }
	source.parkNativeWindow = func() {}
	require.NoError(t, source.AdvanceNativeWindow(n.settled, n.settledHash), "an unknown registry disposition holds without a fault")
	require.Empty(t, stopped)
	require.Nil(t, source.windowFault)
	require.True(t, source.registryOriginsUnknownHeld)
	require.Equal(t, frontier, source.windowFrontier, "the frontier stays while the origins are unknown")
	after, err := source.retention.store.Get([]byte(finalityRetentionKey))
	require.NoError(t, err)
	require.Equal(t, before, after, "nothing is released or converted")
	for unit, raw := range n.retained() {
		got, readErr := source.retention.read(unit, 2, n.originHash)
		require.NoError(t, readErr)
		require.Equal(t, raw, got)
		i, found := source.retention.position(unit, n.originHash)
		require.True(t, found)
		require.Equal(t, window, source.retention.entries[i].Consumers)
	}

	// The history becomes authenticable again.
	require.NoError(t, n.results.Put(n.originHash, resultRaw))
	require.NoError(t, source.AdvanceNativeWindow(n.settled, n.settledHash))
	require.False(t, source.registryOriginsUnknownHeld)
	require.EqualValues(t, n.settled.(*block.HeaderV3).TimestampMs, source.windowFrontier, "the frontier moves to the settled header")
	for unit, raw := range n.retained() {
		got, readErr := source.retention.read(unit, 2, n.originHash)
		require.NoError(t, readErr)
		require.Equal(t, raw, got)
		i, found := source.retention.position(unit, n.originHash)
		require.True(t, found)
		require.Equal(t, [][]byte{source.registryConsumer(n.originHash)}, source.retention.entries[i].Consumers,
			"the confirmed origin moves from the window to the registry class")
	}
}
