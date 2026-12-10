package core

import (
	"fmt"
	"testing"

	"github.com/stretchr/testify/require"
)

// Architecture 568-591: the supported enforcement boundary is jointly
// determined by the loaded native epoch and round configuration.
func TestQualBaseO3V3ConfigurationScope(t *testing.T) {
	paths, overlay := qualDRWALoadedFiles(t)
	candidate, err := LoadDRWAConfigurationCandidate(paths, overlay, DRWAConfigurationSupport{
		RelayedV3: true, RegisterMetaESDTPath: true,
	})
	require.NoError(t, err)
	beforeEpochs, beforeRounds := candidate.ActivationInventory()
	for _, tc := range []struct {
		name  string
		epoch uint32
		round uint64
	}{
		{"pre-supernova", 1, 440},
		{"epoch-before-enforcement", 2, 440},
		{"drain-window", 3, 439},
	} {
		t.Run(tc.name, func(t *testing.T) {
			require.False(t, candidate.Enabled(tc.epoch, tc.round))
			require.EqualError(t, candidate.CheckEnforcedBlock(tc.epoch, tc.round),
				fmt.Sprintf("DRWA is inactive for epoch %d round %d", tc.epoch, tc.round))
			epochs, rounds := candidate.ActivationInventory()
			require.Equal(t, beforeEpochs, epochs)
			require.Equal(t, beforeRounds, rounds)
		})
	}
	require.True(t, candidate.Enabled(3, 440))
	require.NoError(t, candidate.CheckEnforcedBlock(3, 440))
}
