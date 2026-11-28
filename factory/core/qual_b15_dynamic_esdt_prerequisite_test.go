package core

import (
	"crypto/sha256"
	"fmt"
	"os"
	"path/filepath"
	"testing"

	"github.com/multiversx/mx-chain-go/common"
	"github.com/multiversx/mx-chain-go/common/enablers"
	"github.com/multiversx/mx-chain-go/common/forking"
	"github.com/multiversx/mx-chain-go/config"
	"github.com/multiversx/mx-chain-go/config/overridableConfig"
	"github.com/stretchr/testify/require"
)

// OWNER_DECISIONS entry 51 (B15): a DRWA-enabled node is admitted only while
// DynamicESDTEnableEpoch <= ESDTEnableEpoch in the configuration it loaded.
// The enforcement epoch of the fixtures is 3, so every case keeps both flags
// active by then; only their order differs.
var qualB15EpochCases = []struct {
	dynamic, esdt uint32
	admitted      bool
}{
	{dynamic: 1, esdt: 1, admitted: true},
	{dynamic: 2, esdt: 2, admitted: true},
	{dynamic: 0, esdt: 1, admitted: true},
	{dynamic: 1, esdt: 2, admitted: true},
	{dynamic: 2, esdt: 1, admitted: false},
	{dynamic: 3, esdt: 0, admitted: false},
}

func qualB15RequireResult(t *testing.T, candidate *DRWAConfigurationCandidate, err error, dynamic, esdt uint32, admitted bool) {
	t.Helper()
	if !admitted {
		require.EqualError(t, err, fmt.Sprintf("DRWA requires DynamicESDTEnableEpoch (%d) <= ESDTEnableEpoch (%d)", dynamic, esdt))
		require.Nil(t, candidate)
		return
	}
	require.NoError(t, err)
	require.NoError(t, candidate.CheckEnforcedBlock(3, 440))
	epochs, _ := candidate.ActivationInventory()
	require.Equal(t, dynamic, epochs["DynamicESDTEnableEpoch"])
	require.Equal(t, esdt, epochs["ESDTEnableEpoch"])
}

// The file loader: the node's own enableEpochs.toml, edited on disk.
func TestQualB15DynamicESDTPrerequisiteFileLoader(t *testing.T) {
	for _, tc := range qualB15EpochCases {
		t.Run(fmt.Sprintf("dynamic_%d_esdt_%d", tc.dynamic, tc.esdt), func(t *testing.T) {
			paths, overlay := qualDRWALoadedFiles(t)
			qualDRWAReplaceLoaded(t, paths.Epoch, "\n    DynamicESDTEnableEpoch = 1",
				fmt.Sprintf("\n    DynamicESDTEnableEpoch = %d", tc.dynamic))
			qualDRWAReplaceLoaded(t, paths.Epoch, "\n    ESDTEnableEpoch = 1",
				fmt.Sprintf("\n    ESDTEnableEpoch = %d", tc.esdt))
			candidate, err := LoadDRWAConfigurationCandidate(paths, overlay, DRWAConfigurationSupport{RelayedV3: true})
			qualB15RequireResult(t, candidate, err, tc.dynamic, tc.esdt, tc.admitted)
		})
	}
}

// Preferences and CLI overrides reach the node through overridableConfig on the
// already loaded objects. The admission reads the effective objects, so an
// override that inverts the order is refused even though the file is valid.
func TestQualB15DynamicESDTPrerequisiteOverrides(t *testing.T) {
	for _, tc := range qualB15EpochCases {
		t.Run(fmt.Sprintf("dynamic_%d_esdt_%d", tc.dynamic, tc.esdt), func(t *testing.T) {
			cfgs, paths, overlay := qualDRWAEffectiveConfigs(t)
			fileBefore, err := os.ReadFile(paths.Epoch)
			require.NoError(t, err)
			require.NoError(t, overridableConfig.OverrideConfigValues([]config.OverridableConfig{
				{File: "enableEpochs.toml", Path: "EnableEpochs.DynamicESDTEnableEpoch", Value: tc.dynamic},
				{File: "enableEpochs.toml", Path: "EnableEpochs.ESDTEnableEpoch", Value: tc.esdt},
			}, cfgs))
			// The file on disk stays admitted: only the effective objects changed.
			fileCandidate, err := LoadDRWAConfigurationCandidate(paths, overlay, DRWAConfigurationSupport{RelayedV3: true})
			require.NoError(t, err)
			require.NotNil(t, fileCandidate)
			fileAfter, err := os.ReadFile(paths.Epoch)
			require.NoError(t, err)
			require.Equal(t, fileBefore, fileAfter)

			candidate, err := NewDRWAConfigurationCandidate(cfgs, 3, DRWAConfigurationSupport{RelayedV3: true})
			qualB15RequireResult(t, candidate, err, tc.dynamic, tc.esdt, tc.admitted)
			// The processing factory's route: the experimental overlay on the effective objects.
			candidate, err = NewDRWAConfigurationCandidateFromOverlay(cfgs, overlay, DRWAConfigurationSupport{ProcessorV1: true, RelayedV3: true})
			qualB15RequireResult(t, candidate, err, tc.dynamic, tc.esdt, tc.admitted)
		})
	}
}

// The node runner's route, used both at original start and at restart of a
// persisted DRWA startup: the pinned overlay on the effective objects.
func TestQualB15DynamicESDTPrerequisitePinnedOverlay(t *testing.T) {
	for _, tc := range qualB15EpochCases {
		t.Run(fmt.Sprintf("dynamic_%d_esdt_%d", tc.dynamic, tc.esdt), func(t *testing.T) {
			cfgs, _, _ := qualDRWAEffectiveConfigs(t)
			cfgs.EpochConfig.EnableEpochs.DynamicESDTEnableEpoch = tc.dynamic
			cfgs.EpochConfig.EnableEpochs.ESDTEnableEpoch = tc.esdt
			dir, err := filepath.EvalSymlinks(t.TempDir())
			require.NoError(t, err)
			overlay := filepath.Join(dir, "drwa.toml")
			raw := []byte("DRWAEnforcementEnableEpoch = 3\n")
			require.NoError(t, os.WriteFile(overlay, raw, 0600))
			candidate, err := NewDRWAConfigurationCandidateFromPinnedOverlay(cfgs, overlay, sha256.Sum256(raw),
				int64(len(raw)), DRWAConfigurationSupport{ProcessorV1: true, RelayedV3: true})
			qualB15RequireResult(t, candidate, err, tc.dynamic, tc.esdt, tc.admitted)
		})
	}
}

// The per-block predicate repeats the prerequisite on the retained handler.
func TestQualB15DynamicESDTPrerequisiteEnforcedBlock(t *testing.T) {
	cfgs, _, _ := qualDRWAEffectiveConfigs(t)
	candidate, err := NewDRWAConfigurationCandidate(cfgs, 3, DRWAConfigurationSupport{RelayedV3: true})
	require.NoError(t, err)
	inverted := cfgs.EpochConfig.EnableEpochs
	inverted.DynamicESDTEnableEpoch, inverted.ESDTEnableEpoch = 2, 1
	candidate.epochs, err = enablers.NewEnableEpochsHandler(inverted, forking.NewGenericEpochNotifier())
	require.NoError(t, err)
	require.EqualError(t, candidate.CheckEnforcedBlock(3, 440), "DRWA requires DynamicESDTEnableEpoch (2) <= ESDTEnableEpoch (1)")
}

// Differential: without DRWA no candidate is built, and the native handler and
// flags accept the inverted order exactly as upstream does.
func TestQualB15DynamicESDTPrerequisiteOrdinaryUnaffected(t *testing.T) {
	cfgs, _, _ := qualDRWAEffectiveConfigs(t)
	cfgs.EpochConfig.EnableEpochs.DynamicESDTEnableEpoch, cfgs.EpochConfig.EnableEpochs.ESDTEnableEpoch = 2, 1
	native, err := enablers.NewEnableEpochsHandler(cfgs.EpochConfig.EnableEpochs, forking.NewGenericEpochNotifier())
	require.NoError(t, err)
	require.True(t, native.IsFlagEnabledInEpoch(common.ESDTFlag, 1))
	require.False(t, native.IsFlagEnabledInEpoch(common.DynamicESDTFlag, 1))
	require.Equal(t, uint32(2), native.GetActivationEpoch(common.DynamicESDTFlag))
	require.Equal(t, uint32(1), native.GetActivationEpoch(common.ESDTFlag))
}
