package processing

import (
	"testing"

	"github.com/multiversx/mx-chain-go/dataRetriever"
	"github.com/stretchr/testify/require"
)

// C9 round 2 (audit c7 7f6988391ca5 F1/F5): the registry release reads the
// persisted snapshot again after the class's final-ordinal read. When the
// snapshot becomes unknown between those reads, the release keeps every
// registry pin and records no fault, on both journal layouts.
func TestQualC9R2UnknownBetweenReleaseReadsKeepsPins(t *testing.T) {
	for _, separate := range []bool{false, true} {
		name := "legacy"
		if separate {
			name = "separate"
		}
		t.Run(name, func(t *testing.T) {
			n := qualC9R2PersistedNode(t, separate)
			source := n.source
			require.NoError(t, source.RegistrySettlementReady())
			require.NoError(t, source.PinNativeWindowRecord(n.headerUnit, n.origin, n.originHash, n.originRaw, nil, nil))
			require.NoError(t, source.PinNativeWindowRecord(dataRetriever.ProofsUnit, n.origin, n.originHash, n.proof, nil, nil))
			require.NoError(t, source.AdvanceNativeWindow(n.settled, n.settledHash))
			for unit := range n.retained() {
				i, found := source.retention.position(unit, n.originHash)
				require.True(t, found)
				require.Equal(t, [][]byte{source.registryConsumer(n.originHash)}, source.retention.entries[i].Consumers)
			}

			finalReads := 0
			realLastUse := source.registryLastUse
			source.registryLastUse = func(root []byte) (map[string]struct{}, error) {
				finalReads++
				final, err := realLastUse(root)
				if finalReads == 1 {
					// Between the two snapshot reads: the parent's execution
					// result becomes absent and the cached proof is dropped.
					source.persistedRegistryProof = nil
					require.NoError(t, n.results.RemoveFromCurrentEpoch(n.originHash))
				}
				return final, err
			}
			stopped := ""
			source.stopNode = func(description string) { stopped = description }
			source.parkNativeWindow = func() {}
			require.NoError(t, source.AdvanceNativeWindow(n.settled, n.settledHash))
			require.Equal(t, 1, finalReads, "the release reached its second snapshot read")
			require.Empty(t, stopped)
			require.Nil(t, source.windowFault)
			require.True(t, source.registryOriginsUnknownHeld)
			for unit, raw := range n.retained() {
				got, err := source.retention.read(unit, 2, n.originHash)
				require.NoError(t, err, "the registry-pinned origin must stay (unit %v)", unit)
				require.Equal(t, raw, got)
			}
		})
	}
}
