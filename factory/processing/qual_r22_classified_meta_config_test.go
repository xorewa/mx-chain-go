package processing

import (
	"crypto/sha256"
	"fmt"
	"os"
	"path/filepath"
	"testing"

	"github.com/multiversx/mx-chain-go/factory/core"
	factoryMock "github.com/multiversx/mx-chain-go/factory/mock"
	"github.com/stretchr/testify/require"
)

// Use the actual classified native factory construction, not a substitute
// finality owner. Independently compute the expected physical slot capacity
// from the declared fixture validity and loaded native round durations.
func r22ClassifiedMetaConfigure(t *testing.T, pcf *processComponentsFactory, enforcement uint32) uint64 {
	t.Helper()
	const validity uint64 = 100
	effective := qualS1EffectiveConfigs(t)
	pcf.config.GeneralSettings = effective.GeneralConfig.GeneralSettings
	raw := []byte(fmt.Sprintf("DRWAEnforcementEnableEpoch = %d\n[DRWASyntheticLifecycle]\nClassifiedSyntheticQualification = true\nMaxCertificateValidityMilliseconds = 100\n", enforcement))
	path := filepath.Join(t.TempDir(), "drwa.toml")
	require.NoError(t, os.WriteFile(path, raw, 0600))
	var err error
	pcf.drwaConfigurationCandidate, err = core.NewDRWAConfigurationCandidateFromPinnedOverlay(effective, path, sha256.Sum256(raw), int64(len(raw)), core.DRWAConfigurationSupport{ProcessorV1: true, RelayedV3: true})
	require.NoError(t, err)
	pcf.coreData.(*factoryMock.CoreComponentsMock).FieldsSizeCheckerField = qualF2R1SizeChecker(t, pcf)
	pcf.drwaInitialProgrammeStartup.Minimum.MaxEverTokens = 8
	require.NotEmpty(t, effective.GeneralConfig.GeneralSettings.ChainParametersByEpoch)
	minRound := effective.GeneralConfig.GeneralSettings.ChainParametersByEpoch[0].RoundDuration
	for _, p := range effective.GeneralConfig.GeneralSettings.ChainParametersByEpoch {
		require.Positive(t, p.RoundDuration)
		if p.RoundDuration < minRound {
			minRound = p.RoundDuration
		}
	}
	require.Positive(t, minRound)
	expected := (validity + minRound - 1) / minRound
	require.Positive(t, expected)
	return expected
}
