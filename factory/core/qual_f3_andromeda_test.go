package core

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/multiversx/mx-chain-go/common"
	"github.com/multiversx/mx-chain-go/common/enablers"
	"github.com/multiversx/mx-chain-go/common/forking"
	"github.com/stretchr/testify/require"
)

func TestQualF3AndromedaLoadedPrerequisite(t *testing.T) {
	for _, tc := range []struct {
		name, replacement string
		admitted          bool
	}{
		{"present", "\n    AndromedaEnableEpoch = 1", true},
		{"explicit genesis", "\n    AndromedaEnableEpoch = 0", true},
		{"late", "\n    AndromedaEnableEpoch = 4", false},
		{"absent", "", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			paths, overlay := qualDRWALoadedFiles(t)
			qualDRWAReplaceLoaded(t, paths.Epoch, "\n    AndromedaEnableEpoch = 1", tc.replacement)
			// The ordinary loader retains its native activation semantics.
			native, err := common.LoadEpochConfig(paths.Epoch)
			require.NoError(t, err)
			handler, err := enablers.NewEnableEpochsHandler(native.EnableEpochs, forking.NewGenericEpochNotifier())
			require.NoError(t, err)
			require.Equal(t, tc.name != "late", handler.IsFlagEnabledInEpoch(common.AndromedaFlag, 3))

			candidate, err := LoadDRWAConfigurationCandidate(paths, overlay, DRWAConfigurationSupport{RelayedV3: true})
			if tc.admitted {
				require.NoError(t, err)
				require.NoError(t, candidate.CheckEnforcedBlock(3, 440))
			} else {
				require.ErrorContains(t, err, "Andromeda")
				require.Nil(t, candidate)
			}
		})
	}
}

func TestQualF3AndromedaEffectivePrerequisite(t *testing.T) {
	cfgs, _, _ := qualDRWAEffectiveConfigs(t)
	cfgs.EpochConfig.EnableEpochs.AndromedaEnableEpoch = 4
	candidate, err := NewDRWAConfigurationCandidate(cfgs, 3, DRWAConfigurationSupport{RelayedV3: true})
	require.ErrorContains(t, err, "Andromeda")
	require.Nil(t, candidate)
}

func TestQualF3EpochConfigMalformed(t *testing.T) {
	path := filepath.Join(t.TempDir(), "epoch.toml")
	_, err := LoadDRWAEpochConfig(path)
	require.Error(t, err)
	for _, body := range []string{"[EnableEpochs", "[EnableEpochs]\nAndromedaEnableEpoch = \"wrong type\""} {
		require.NoError(t, os.WriteFile(path, []byte(body), 0600))
		_, err = LoadDRWAEpochConfig(path)
		require.Error(t, err)
	}
}
