package core

import (
	"os"
	"testing"

	"github.com/stretchr/testify/require"
)

// V3 D1/L2 precondition P1: the enforcement predicate the shard owners use
// (DRWAConfigurationCandidate.Enabled, wired as EnforcedAt in
// factory/processing/drwaDirectHolderOwner.go and as the built-in admission's
// predicate) is a pure function of (epoch, round) of the loaded configuration:
// two nodes loading the same files answer identically at every coordinate, and
// the answer is monotone (once enforced, every later epoch/round is enforced).
// Source and destination therefore disagree only when their executed headers
// have different coordinates (an epoch transition), never by local history.
func TestQualV3EnforcedAtIsPureAndMonotone(t *testing.T) {
	support := DRWAConfigurationSupport{RelayedV3: true, RegisterMetaESDTPath: true}
	load := func() *DRWAConfigurationCandidate {
		paths, overlay := qualDRWALoadedFiles(t)
		require.NoError(t, os.WriteFile(overlay, []byte("DRWAEnforcementEnableEpoch = 2\n"), 0600))
		candidate, err := LoadDRWAConfigurationCandidate(paths, overlay, support)
		require.NoError(t, err)
		return candidate
	}
	source, destination := load(), load()
	const enforcementEpoch, supernovaRound = 2, 440
	for epoch := uint32(0); epoch <= 6; epoch++ {
		for round := uint64(430); round <= 450; round++ {
			got := source.Enabled(epoch, round)
			require.Equal(t, got, destination.Enabled(epoch, round), "epoch %d round %d", epoch, round)
			require.Equal(t, epoch >= enforcementEpoch && round >= supernovaRound, got, "epoch %d round %d", epoch, round)
			if got {
				require.True(t, source.Enabled(epoch+1, round), "monotone in epoch")
				require.True(t, source.Enabled(epoch, round+1), "monotone in round")
			}
		}
	}
	require.False(t, (*DRWAConfigurationCandidate)(nil).Enabled(9, 9999), "no configuration never enforces")
}
