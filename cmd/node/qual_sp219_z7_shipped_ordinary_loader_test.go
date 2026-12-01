package main

import (
	"os"
	"path/filepath"
	"reflect"
	"testing"

	"github.com/multiversx/mx-chain-core-go/core"
	"github.com/multiversx/mx-chain-go/common"
	"github.com/multiversx/mx-chain-go/config"
	"github.com/multiversx/mx-chain-go/config/overridableConfig"
	logger "github.com/multiversx/mx-chain-logger-go"
	"github.com/stretchr/testify/require"
	"github.com/urfave/cli"
)

// Compare the ordinary native CLI loader and preferences step with the actual
// shipped inputs, not replacement TOML or a configured package. The action
// stops after loading data; no runner, network, state or keys are opened.
func TestQualSP219Z7ShippedOrdinaryCLILoader(t *testing.T) {
	path := func(name string) string { return filepath.Join("config", name) }
	files := []string{"config.toml", "api.toml", "economics.toml", "systemSmartContractsConfig.toml", "ratings.toml", "prefs.toml", "external.toml", "p2p.toml", "fullArchiveP2P.toml", "enableEpochs.toml", "enableRounds.toml", "nodesSetup.json"}
	before := make(map[string][]byte, len(files))
	for _, name := range files {
		var err error
		before[name], err = os.ReadFile(path(name))
		require.NoError(t, err, name)
	}

	for _, variant := range []struct {
		name  string
		extra []string
	}{
		{"shipped_defaults", nil},
		{"ordinary_display_and_observer_preference", []string{"--display-name", "ordinary-display", "--keybase-identity", "ordinary-identity", "--destination-shard-as-observer", "1"}},
	} {
		t.Run(variant.name, func(t *testing.T) {
			expected := &config.Configs{}
			var err error
			expected.GeneralConfig, err = common.LoadMainConfig(path("config.toml"))
			require.NoError(t, err)
			expected.ApiRoutesConfig, err = common.LoadApiConfig(path("api.toml"))
			require.NoError(t, err)
			expected.EconomicsConfig, err = common.LoadEconomicsConfig(path("economics.toml"))
			require.NoError(t, err)
			expected.SystemSCConfig, err = common.LoadSystemSmartContractsConfig(path("systemSmartContractsConfig.toml"))
			require.NoError(t, err)
			expected.RatingsConfig, err = common.LoadRatingsConfig(path("ratings.toml"))
			require.NoError(t, err)
			expected.PreferencesConfig, err = common.LoadPreferencesConfig(path("prefs.toml"))
			require.NoError(t, err)
			expected.ExternalConfig, err = common.LoadExternalConfig(path("external.toml"))
			require.NoError(t, err)
			expected.MainP2pConfig, err = common.LoadP2PConfig(path("p2p.toml"))
			require.NoError(t, err)
			expected.FullArchiveP2pConfig, err = common.LoadP2PConfig(path("fullArchiveP2P.toml"))
			require.NoError(t, err)
			expected.EpochConfig, err = common.LoadEpochConfig(path("enableEpochs.toml"))
			require.NoError(t, err)
			expected.RoundConfig, err = common.LoadRoundConfig(path("enableRounds.toml"))
			require.NoError(t, err)
			expected.NodesConfig = &config.NodesConfig{}
			require.NoError(t, core.LoadJsonFile(expected.NodesConfig, path("nodesSetup.json")))
			require.Empty(t, expected.PreferencesConfig.Preferences.OverridableConfigTomlValues)
			if len(variant.extra) != 0 {
				expected.PreferencesConfig.Preferences.NodeDisplayName = "ordinary-display"
				expected.PreferencesConfig.Preferences.Identity = "ordinary-identity"
				expected.PreferencesConfig.Preferences.DestinationShardAsObserver = "1"
			}

			app := cli.NewApp()
			app.Flags = getFlags()
			invoked := false
			app.Action = func(ctx *cli.Context) error {
				invoked = true
				got, err := readConfigs(ctx, logger.GetOrCreate("qual-stock-ordinary-loader"))
				require.NoError(t, err)
				require.NotNil(t, got)
				require.NotNil(t, got.ConfigurationPathsHolder)
				paths := got.ConfigurationPathsHolder
				actualPaths := []string{paths.MainConfig, paths.ApiRoutes, paths.Economics, paths.SystemSC, paths.Ratings, paths.Preferences, paths.External, paths.MainP2p, paths.FullArchiveP2p, paths.Epoch, paths.RoundActivation, paths.Nodes}
				for i, name := range files {
					require.Equal(t, path(name), filepath.Clean(actualPaths[i]))
				}
				require.Empty(t, got.PreferencesConfig.Preferences.OverridableConfigTomlValues)
				// The no-override path is the next ordinary startup step. It is
				// exercised on the loaded objects without constructing a node.
				require.NoError(t, overridableConfig.OverrideConfigValues(got.PreferencesConfig.Preferences.OverridableConfigTomlValues, got))
				require.NoError(t, overridableConfig.OverrideConfigValues(expected.PreferencesConfig.Preferences.OverridableConfigTomlValues, expected))
				actual := []interface{}{got.GeneralConfig, got.ApiRoutesConfig, got.EconomicsConfig, got.SystemSCConfig, got.RatingsConfig, got.PreferencesConfig, got.ExternalConfig, got.MainP2pConfig, got.FullArchiveP2pConfig, got.EpochConfig, got.RoundConfig, got.NodesConfig}
				want := []interface{}{expected.GeneralConfig, expected.ApiRoutesConfig, expected.EconomicsConfig, expected.SystemSCConfig, expected.RatingsConfig, expected.PreferencesConfig, expected.ExternalConfig, expected.MainP2pConfig, expected.FullArchiveP2pConfig, expected.EpochConfig, expected.RoundConfig, expected.NodesConfig}
				for i, name := range files {
					// Report the public file name, not the object's full contents.
					require.True(t, reflect.DeepEqual(want[i], actual[i]), "ordinary native object differs: %s", name)
				}
				return nil
			}
			require.NoError(t, app.Run(append([]string{"ordinary-stock-loader"}, variant.extra...)))
			require.True(t, invoked)
			for _, name := range files {
				contents, err := os.ReadFile(path(name))
				require.NoError(t, err)
				require.True(t, reflect.DeepEqual(before[name], contents), "input changed: %s", name)
			}
		})
	}
}
