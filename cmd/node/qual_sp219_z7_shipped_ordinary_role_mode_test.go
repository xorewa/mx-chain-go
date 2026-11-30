package main

import (
	"path/filepath"
	"reflect"
	"testing"

	"github.com/multiversx/mx-chain-go/common"
	"github.com/multiversx/mx-chain-go/config/overridableConfig"
	logger "github.com/multiversx/mx-chain-logger-go"
	"github.com/stretchr/testify/require"
	"github.com/urfave/cli"
)

// The ordinary role options are independent of the native file defaults. Use
// the shipped files and the complete native flags-application stage, without
// calling the node runner, opening keys or starting any services.
func TestQualSP219Z7ShippedOrdinaryRoleModeFlags(t *testing.T) {
	cases := []struct {
		name, destination, mode string
		shard                   uint32
		lookup                  bool
	}{
		{"native_default", "", "", common.DisabledShardIDAsObserver, false},
		{"observer_without_lookup", "1", "", 1, false},
		{"lookup_observer_0", "0", "db-lookup-extension", 0, true},
		{"lookup_observer_1", "1", "db-lookup-extension", 1, true},
		{"lookup_observer_2", "2", "db-lookup-extension", 2, true},
		{"lookup_observer_metachain", "metachain", "db-lookup-extension", common.MetachainShardId, true},
	}
	for _, point := range cases {
		t.Run(point.name, func(t *testing.T) {
			wantMain, err := common.LoadMainConfig(filepath.Join("config", "config.toml"))
			require.NoError(t, err)
			wantPrefs, err := common.LoadPreferencesConfig(filepath.Join("config", "prefs.toml"))
			require.NoError(t, err)
			require.Equal(t, "disabled", wantPrefs.Preferences.DestinationShardAsObserver)
			require.Empty(t, wantPrefs.Preferences.OverridableConfigTomlValues)
			require.False(t, wantMain.DbLookupExtensions.Enabled)
			require.True(t, wantMain.StoragePruning.Enabled)
			require.False(t, wantPrefs.Preferences.FullArchive)
			args := []string{"ordinary-role-mode"}
			if point.destination != "" {
				args = append(args, "--destination-shard-as-observer", point.destination)
				wantPrefs.Preferences.DestinationShardAsObserver = point.destination
			}
			if point.mode != "" {
				args = append(args, "--operation-mode", point.mode)
			}

			app := cli.NewApp()
			app.Flags = getFlags()
			invoked := false
			app.Action = func(ctx *cli.Context) error {
				invoked = true
				log := logger.GetOrCreate("qual-ordinary-role-mode")
				got, err := readConfigs(ctx, log)
				require.NoError(t, err)
				require.True(t, reflect.DeepEqual(wantMain, got.GeneralConfig), "ordinary main input before flag compatibility")
				require.True(t, reflect.DeepEqual(wantPrefs, got.PreferencesConfig), "ordinary role preference before flag compatibility")
				require.NoError(t, overridableConfig.OverrideConfigValues(got.PreferencesConfig.Preferences.OverridableConfigTomlValues, got))
				flags := getFlagsConfig(ctx, log)
				require.False(t, flags.EnablePprof)
				require.Equal(t, point.mode, flags.OperationMode)
				require.NoError(t, applyFlags(ctx, got, flags, log))
				wantMain.DbLookupExtensions.Enabled = point.lookup
				require.True(t, reflect.DeepEqual(wantMain, got.GeneralConfig), "only ordinary compatible role option changes main")
				require.True(t, reflect.DeepEqual(wantPrefs, got.PreferencesConfig), "other ordinary preferences stay unchanged")
				require.Equal(t, point.mode, got.FlagsConfig.OperationMode)
				require.Equal(t, point.lookup, got.GeneralConfig.DbLookupExtensions.Enabled)
				require.True(t, got.GeneralConfig.StoragePruning.Enabled)
				shard, err := common.ProcessDestinationShardAsObserver(got.PreferencesConfig.Preferences.DestinationShardAsObserver)
				require.NoError(t, err)
				require.Equal(t, point.shard, shard)
				return nil
			}
			require.NoError(t, app.Run(args))
			require.True(t, invoked)
		})
	}
}
