package drwa

import (
	"testing"

	"github.com/stretchr/testify/require"
)

func TestQualR38SetupDispatchUsesOriginRoster(t *testing.T) {
	var missing *SetupOrigin
	require.Nil(t, missing.EnabledPhaseNames())
	for _, tc := range []struct {
		name          string
		preSeal, open bool
		phases        []string
	}{
		{"base", false, false, SetupPhaseNames()},
		{"admin", true, false, []string{setupReadinessPhase, SetupPreSealAdminPhase, "SETUP_SEALED", setupQuiescencePhase}},
		{"open", false, true, append(SetupPhaseNames(), "OPEN")},
		{"both", true, true, []string{setupReadinessPhase, SetupPreSealAdminPhase, "SETUP_SEALED", setupQuiescencePhase, "OPEN"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			origin := &SetupOrigin{preSealRequired: tc.preSeal, openEvidenceRequired: tc.open}
			roster := origin.EnabledPhaseNames()
			require.Equal(t, tc.phases, roster)
			for _, phase := range roster {
				source, check, err := origin.Phase(phase)
				require.NoError(t, err)
				require.NotNil(t, source)
				require.NotNil(t, check)
			}
			roster[0] = "changed"
			require.Equal(t, tc.phases, origin.EnabledPhaseNames())
			if !tc.preSeal {
				_, _, err := origin.Phase(SetupPreSealAdminPhase)
				require.ErrorIs(t, err, ErrSetupOrigin)
			}
			if !tc.open {
				_, _, err := origin.Phase("OPEN")
				require.ErrorIs(t, err, ErrSetupOrigin)
			}
		})
	}
}
