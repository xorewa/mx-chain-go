package drwa

import (
	"testing"

	"github.com/stretchr/testify/require"
)

// Test-scoped observations of the normative A1405–1420 order. No live
// authority proof, certificate, pointer write or synthetic release installer.
func TestQualSP256AdjacentRootProgression(t *testing.T) {
	for _, lineage := range []RootLineage{RootDrwaAuthAdmin, RootRecoveryAuthority, RootNetworkGovernance} {
		phases := []RootFencePhase{
			RootFenceDisseminating, RootFenceTargetReadiness,
			RootFenceCurrentConvergence, RootFenceClearConvergence, RootFenceTerminal,
		}
		var observations []RootTransitionProgress
		for _, phase := range phases {
			observations = append(observations, qualF3RootProgress(lineage, phase))
		}
		for i, p := range observations {
			require.NoError(t, ValidateAdjacentRootProgress(p, p))
			if i+1 < len(observations) {
				require.NoError(t, ValidateAdjacentRootProgress(p, observations[i+1]))
			}
		}
	}
}

func TestQualSP256AdjacentObservationCompleteness(t *testing.T) {
	prior := qualF3RootProgress(RootDrwaAuthAdmin, RootFenceDisseminating)
	next := qualF3RootProgress(RootDrwaAuthAdmin, RootFenceTargetReadiness)
	// Independent detached observation checks: unavailable or unrelated
	// observations are not a complete sequence of the same record.
	require.ErrorIs(t, ValidateAdjacentRootProgress(RootTransitionProgress{}, next), ErrRootEffectivity)
	unrelated := qualF3RootProgress(RootRecoveryAuthority, RootFenceTargetReadiness)
	require.ErrorIs(t, ValidateAdjacentRootProgress(prior, unrelated), ErrRootEffectivity)
	// A reporting snapshot with a gap is not adjacent evidence.
	later := qualF3RootProgress(RootDrwaAuthAdmin, RootFenceCurrentConvergence)
	require.ErrorIs(t, ValidateAdjacentRootProgress(prior, later), ErrRootEffectivity)
	require.ErrorIs(t, ValidateAdjacentRootProgress(next, prior), ErrRootEffectivity)
	// Set comparison itself is representation independent.
	require.True(t, rootCreditsRetained([]uint32{0, 2}, []uint32{2, 1, 0}))
	require.False(t, rootCreditsRetained([]uint32{0, 2}, []uint32{2}))
	// A partial reporting snapshot of one phase cannot certify continuity.
	incomplete := prior
	incomplete.FenceACK = []uint32{2}
	require.ErrorIs(t, ValidateAdjacentRootProgress(prior, incomplete), ErrRootEffectivity)
}
