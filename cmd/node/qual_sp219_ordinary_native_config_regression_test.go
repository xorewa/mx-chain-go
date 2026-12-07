package main

import (
	"io"
	"os"
	"path/filepath"
	"testing"

	"github.com/multiversx/mx-chain-go/config/overridableConfig"
	"github.com/multiversx/mx-chain-go/testscommon"
	"github.com/stretchr/testify/require"
	"github.com/urfave/cli"
)

// A missing ordinary local input must be reported by the native loader before
// any component receives a partial configuration. Use the shipped remaining
// inputs, keeping every input unchanged and never invoking startup.
func TestQualSP219OrdinaryMissingConfigInputs(t *testing.T) {
	inputs := []cli.StringFlag{
		configurationFile, configurationApiFile, configurationEconomicsFile,
		configurationSystemSCFile, configurationRatingsFile, configurationPreferencesFile,
		externalConfigFile, p2pConfigurationFile, fullArchiveP2PConfigurationFile,
		epochConfigurationFile, roundConfigurationFile, nodesFile,
	}
	for _, input := range inputs {
		t.Run(input.Name, func(t *testing.T) {
			path := filepath.Join(t.TempDir(), "not-provided")
			app := cli.NewApp()
			app.Writer, app.ErrWriter = io.Discard, io.Discard
			app.Flags = getFlags()
			called := false
			app.Action = func(ctx *cli.Context) error {
				called = true
				got, err := readConfigs(ctx, &testscommon.LoggerStub{})
				require.Nil(t, got)
				require.ErrorIs(t, err, os.ErrNotExist)
				return nil
			}
			require.NoError(t, app.Run([]string{"ordinary-missing-input", "--" + input.Name, path}))
			require.True(t, called)
			require.NoFileExists(t, path)
		})
	}
}

// Exercise conventional explicit role/storage settings in the genuine native
// CLI config action, without opening storage, endpoints or keys.
func TestQualSP219OrdinaryNativeFlagMapping(t *testing.T) {
	app := cli.NewApp()
	app.Writer, app.ErrWriter = io.Discard, io.Discard
	app.Flags = getFlags()
	called := false
	app.Action = func(ctx *cli.Context) error {
		called = true
		log := &testscommon.LoggerStub{}
		cfg, err := readConfigs(ctx, log)
		require.NoError(t, err)
		require.NoError(t, overridableConfig.OverrideConfigValues(cfg.PreferencesConfig.Preferences.OverridableConfigTomlValues, cfg))
		flags := getFlagsConfig(ctx, log)
		require.NoError(t, applyFlags(ctx, cfg, flags, log))

		require.Equal(t, "16000", cfg.MainP2pConfig.Node.Port)
		require.Equal(t, "17000", cfg.FullArchiveP2pConfig.Node.Port)
		require.Equal(t, []string{"READ"}, cfg.GeneralConfig.StateAccessesCollectorConfig.TypesToCollect)
		require.True(t, cfg.GeneralConfig.GeneralSettings.StartInEpochEnabled)
		require.EqualValues(t, 8, cfg.GeneralConfig.StoragePruning.NumEpochsToKeep)
		require.EqualValues(t, 4, cfg.GeneralConfig.StoragePruning.NumActivePersisters)
		require.EqualValues(t, 1, cfg.PreferencesConfig.Preferences.RedundancyLevel)
		require.False(t, cfg.PreferencesConfig.Preferences.FullArchive)
		require.EqualValues(t, 4294967296, cfg.GeneralConfig.Health.MemoryUsageToCreateProfiles)
		require.True(t, cfg.GeneralConfig.StateTriesConfig.SnapshotsEnabled)
		require.False(t, cfg.ImportDbConfig.IsImportDBMode)
		require.Same(t, flags, cfg.FlagsConfig)
		return nil
	}
	args := []string{"ordinary-native-flags",
		"--" + port.Name, "16000",
		"--" + fullArchivePort.Name, "17000",
		"--" + stateAccessesTypesToCollect.Name, "READ",
		"--" + startInEpoch.Name,
		"--" + numEpochsToSave.Name, "8",
		"--" + numActivePersisters.Name, "4",
		"--" + redundancyLevel.Name, "1",
		"--" + fullArchive.Name + "=false",
		"--" + memoryUsageToCreateProfiles.Name, "4294967296",
		"--" + snapshotsEnabled.Name + "=true",
	}
	require.NoError(t, app.Run(args))
	require.True(t, called)
}
