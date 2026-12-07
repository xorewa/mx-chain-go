package main

import (
	"bytes"
	"os"
	"path/filepath"
	"testing"

	logger "github.com/multiversx/mx-chain-logger-go"
	"github.com/stretchr/testify/require"
	"github.com/urfave/cli"
)

// Qualify explicit selection of the public main configuration using an
// ordinary reporting interval. The loader is invoked; no polling or
// node construction takes place.
func TestQualSP219OrdinarySelectedMainStatusInterval(t *testing.T) {
	const shippedPath = "config/config.toml"
	shipped, err := os.ReadFile(shippedPath)
	require.NoError(t, err)
	before := []byte("StatusPollingIntervalSec = 2")
	after := []byte("StatusPollingIntervalSec = 7")
	require.Equal(t, 1, bytes.Count(shipped, before))
	selected := bytes.Replace(shipped, before, after, 1)
	path := filepath.Join(t.TempDir(), "reporting-config.toml")
	require.NoError(t, os.WriteFile(path, selected, 0600))

	app := cli.NewApp()
	app.Flags = getFlags()
	invocations := 0
	app.Action = func(ctx *cli.Context) error {
		invocations++
		cfg, loadErr := readConfigs(ctx, logger.GetOrCreate("qual-ordinary-main-status-config"))
		require.NoError(t, loadErr)
		require.NotNil(t, cfg)
		require.NotNil(t, cfg.ConfigurationPathsHolder)
		require.NotNil(t, cfg.GeneralConfig)
		require.Equal(t, path, cfg.ConfigurationPathsHolder.MainConfig)
		require.Equal(t, 7, cfg.GeneralConfig.GeneralSettings.StatusPollingIntervalSec)
		return nil
	}

	require.NoError(t, app.Run([]string{"ordinary-reporting-loader", "--config", path}))
	require.Equal(t, 1, invocations)
	preserved, err := os.ReadFile(path)
	require.NoError(t, err)
	require.Equal(t, selected, preserved)
	original, err := os.ReadFile(shippedPath)
	require.NoError(t, err)
	require.Equal(t, shipped, original)
}
