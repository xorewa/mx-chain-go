package main

import (
	"os"
	"path/filepath"
	"testing"

	logger "github.com/multiversx/mx-chain-logger-go"
	"github.com/stretchr/testify/require"
	"github.com/urfave/cli"
)

// The ordinary CLI loader accepts a selected preferences file and an
// independently supplied display label. This stops at configuration loading;
// no node, services, or persistent state are constructed.
func TestQualSP219OrdinarySelectedPreferencesDisplayName(t *testing.T) {
	const fileLabel = "ordinary-file-display"
	const flagLabel = "ordinary-cli-display"
	fixture := []byte("[Preferences]\nNodeDisplayName = \"" + fileLabel + "\"\n")
	path := filepath.Join(t.TempDir(), "display-preferences.toml")
	require.NoError(t, os.WriteFile(path, fixture, 0600))

	for _, tc := range []struct {
		name  string
		extra []string
		want  string
	}{
		{name: "selected_file", want: fileLabel},
		{name: "explicit_display_flag", extra: []string{"--display-name", flagLabel}, want: flagLabel},
	} {
		t.Run(tc.name, func(t *testing.T) {
			app := cli.NewApp()
			app.Flags = getFlags()
			invocations := 0
			app.Action = func(ctx *cli.Context) error {
				invocations++
				got, err := readConfigs(ctx, logger.GetOrCreate("qual-ordinary-selected-preferences"))
				require.NoError(t, err)
				require.NotNil(t, got)
				require.NotNil(t, got.ConfigurationPathsHolder)
				require.NotNil(t, got.PreferencesConfig)
				require.Equal(t, path, got.ConfigurationPathsHolder.Preferences)
				require.Equal(t, tc.want, got.PreferencesConfig.Preferences.NodeDisplayName)
				return nil
			}

			args := append([]string{"ordinary-preferences-loader", "--config-preferences", path}, tc.extra...)
			require.NoError(t, app.Run(args))
			require.Equal(t, 1, invocations)
			after, err := os.ReadFile(path)
			require.NoError(t, err)
			require.Equal(t, fixture, after)
		})
	}
}
