package processing

import (
	"strings"
	"testing"

	"github.com/multiversx/mx-chain-go/dataRetriever"
	"github.com/stretchr/testify/require"
)

// C9 round 2 (audit c7 7f6988391ca5 F2): an unknown registry snapshot on a
// persisted shard withholds release with one log line per episode, not one
// per block; a known snapshot ends the episode, and a later one logs again.
func TestQualC9R2UnknownHoldLoggedOncePerEpisode(t *testing.T) {
	const line = "DRWA registry origins unknown on a persisted shard: native window release withheld"
	n := qualC9R2PersistedNode(t, true)
	source := n.source
	require.NoError(t, source.RegistrySettlementReady())
	require.NoError(t, source.PinNativeWindowRecord(n.headerUnit, n.origin, n.originHash, n.originRaw, nil, nil))
	require.NoError(t, source.PinNativeWindowRecord(dataRetriever.ProofsUnit, n.origin, n.originHash, n.proof, nil, nil))
	require.NoError(t, source.AdvanceNativeWindow(n.settled, n.settledHash))
	resultRaw, err := n.results.Get(n.originHash)
	require.NoError(t, err)

	unknown := func() {
		source.persistedRegistryProof = nil
		require.NoError(t, n.results.RemoveFromCurrentEpoch(n.originHash))
	}
	unknown()
	logged := claudeExt4CaptureLog(t, func() {
		for i := 0; i < 3; i++ {
			require.NoError(t, source.AdvanceNativeWindow(n.settled, n.settledHash))
		}
	})
	require.Equal(t, 1, strings.Count(logged, line), "one line for the whole unknown episode")
	require.True(t, source.registryOriginsUnknownHeld)
	require.NotContains(t, logged, "key not found", "the line carries fixed fields only, not the store error")

	// The snapshot becomes known: the episode ends without a fault.
	require.NoError(t, n.results.Put(n.originHash, resultRaw))
	source.persistedRegistryProof = nil
	require.NoError(t, source.AdvanceNativeWindow(n.settled, n.settledHash))
	require.False(t, source.registryOriginsUnknownHeld)

	unknown()
	logged = claudeExt4CaptureLog(t, func() {
		require.NoError(t, source.AdvanceNativeWindow(n.settled, n.settledHash))
	})
	require.Equal(t, 1, strings.Count(logged, line), "a new episode logs once again")
	for unit, raw := range n.retained() {
		got, readErr := source.retention.read(unit, 2, n.originHash)
		require.NoError(t, readErr)
		require.Equal(t, raw, got)
	}
}
