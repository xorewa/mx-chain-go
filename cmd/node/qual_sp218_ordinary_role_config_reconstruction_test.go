package main

import (
	"path/filepath"
	"testing"

	"github.com/multiversx/mx-chain-go/common"
	"github.com/multiversx/mx-chain-go/config"
	"github.com/multiversx/mx-chain-go/config/overridableConfig"
	logger "github.com/multiversx/mx-chain-logger-go"
	"github.com/stretchr/testify/require"
	"github.com/urfave/cli"
)

// Configuration-only comparator for SP2-18 T09-M6/T43/C07. The expected
// changes come from pinned upstream v2.1.9 (5123176d1f), flags.go's
// processConfigFullArchiveMode/processSnapshotLessObserverMode and
// common/operationmodes.ProcessHistoricalBalancesMode. No node is started.
func TestQualSP218OrdinaryRoleConfigReconstruction(t *testing.T) {
	archive := func(c *config.Config, p *config.Preferences) {
		p.Preferences.FullArchive = true
		c.GeneralSettings.StartInEpochEnabled = false
		c.StoragePruning.ValidatorCleanOldEpochsData = false
		c.StoragePruning.ObserverCleanOldEpochsData = false
		c.StoragePruning.Enabled = true
	}
	lookup := func(c *config.Config, _ *config.Preferences) {
		c.DbLookupExtensions.Enabled = true
		c.StoragePruning.Enabled = true
	}
	historical := func(c *config.Config, p *config.Preferences) {
		archive(c, p)
		c.StoragePruning.AccountsTrieCleanOldEpochsData = false
		c.StateTriesConfig.AccountsStatePruningEnabled = false
		lookup(c, p)
	}
	snapshotless := func(c *config.Config, _ *config.Preferences) {
		c.StoragePruning.ObserverCleanOldEpochsData = true
		c.StateTriesConfig.SnapshotsEnabled = false
		c.StateTriesConfig.AccountsStatePruningEnabled = true
	}

	for _, tc := range []struct {
		name, destination, mode string
		shard                   uint32
		explicitArchive         bool
		expected                func(*config.Config, *config.Preferences)
	}{
		{"archive_validator_preference", "", "", common.DisabledShardIDAsObserver, true, archive},
		{"archive_shard_observer", "0", "full-archive", 0, false, archive},
		{"archive_meta_observer_lookup", "metachain", "full-archive,db-lookup-extension", common.MetachainShardId, false, func(c *config.Config, p *config.Preferences) { archive(c, p); lookup(c, p) }},
		{"historical_balances_shard_observer", "2", "historical-balances", 2, false, historical},
		{"snapshotless_shard_observer", "1", "snapshotless-observer", 1, false, snapshotless},
		{"snapshotless_meta_observer_lookup", "metachain", "snapshotless-observer,db-lookup-extension", common.MetachainShardId, false, func(c *config.Config, p *config.Preferences) { lookup(c, p); snapshotless(c, p) }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			wantMain, err := common.LoadMainConfig(filepath.Join("config", "config.toml"))
			require.NoError(t, err)
			wantPrefs, err := common.LoadPreferencesConfig(filepath.Join("config", "prefs.toml"))
			require.NoError(t, err)
			require.Empty(t, wantPrefs.Preferences.OverridableConfigTomlValues)
			args := []string{"ordinary-role-reconstruction"}
			if tc.destination != "" {
				args = append(args, "--destination-shard-as-observer", tc.destination)
				wantPrefs.Preferences.DestinationShardAsObserver = tc.destination
			}
			if tc.mode != "" {
				args = append(args, "--operation-mode", tc.mode)
			}
			if tc.explicitArchive {
				args = append(args, "--full-archive")
			}
			tc.expected(wantMain, wantPrefs)

			load := func() *config.Configs {
				t.Helper()
				app := cli.NewApp()
				app.Flags = getFlags()
				var got *config.Configs
				app.Action = func(ctx *cli.Context) error {
					log := logger.GetOrCreate("qual-ordinary-role-reconstruction")
					var readErr error
					got, readErr = readConfigs(ctx, log)
					require.NoError(t, readErr)
					require.NoError(t, overridableConfig.OverrideConfigValues(got.PreferencesConfig.Preferences.OverridableConfigTomlValues, got))
					flags := getFlagsConfig(ctx, log)
					require.False(t, flags.EnablePprof)
					require.NoError(t, applyFlags(ctx, got, flags, log))
					return nil
				}
				require.NoError(t, app.Run(args))
				require.NotNil(t, got)
				require.Equal(t, wantMain, got.GeneralConfig)
				require.Equal(t, wantPrefs, got.PreferencesConfig)
				require.Equal(t, tc.mode, got.FlagsConfig.OperationMode)
				shard, err := common.ProcessDestinationShardAsObserver(got.PreferencesConfig.Preferences.DestinationShardAsObserver)
				require.NoError(t, err)
				require.Equal(t, tc.shard, shard)
				return got
			}
			first, second := load(), load()
			require.NotSame(t, first.GeneralConfig, second.GeneralConfig)
			require.NotSame(t, first.PreferencesConfig, second.PreferencesConfig)
			require.Equal(t, first.GeneralConfig, second.GeneralConfig)
			require.Equal(t, first.PreferencesConfig, second.PreferencesConfig)
		})
	}
}
