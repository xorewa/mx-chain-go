package main

import (
	"errors"
	"io"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/multiversx/mx-chain-go/config/overridableConfig"
	"github.com/multiversx/mx-chain-go/testscommon"
	"github.com/pelletier/go-toml"
	"github.com/stretchr/testify/require"
	"github.com/urfave/cli"
)

type ordinaryLogRotationConsumer struct {
	calls    int
	duration time.Duration
	size     uint64
	err      error
}

func (consumer *ordinaryLogRotationConsumer) ChangeFileLifeSpan(duration time.Duration, size uint64) error {
	consumer.calls++
	consumer.duration = duration
	consumer.size = size
	return consumer.err
}
func (consumer *ordinaryLogRotationConsumer) Close() error         { return nil }
func (consumer *ordinaryLogRotationConsumer) IsInterfaceNil() bool { return consumer == nil }

// Keep the genuine ordinary config-file selection, native loading and
// rotation consumer call together. Only the file-logger dependency is
// observed here; no runner or background logger is constructed.
func TestQualSP219OrdinaryLogConfigConsumer(t *testing.T) {
	shipped, err := os.ReadFile("config/config.toml")
	require.NoError(t, err)
	for _, tc := range []struct {
		name    string
		seconds int64
		size    int64
		custom  bool
	}{
		{name: "stock", seconds: 86400, size: 1024},
		{name: "selected", seconds: 3600, size: 128, custom: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			body := shipped
			if tc.custom {
				tree, err := toml.LoadBytes(shipped)
				require.NoError(t, err)
				tree.Set("Logs.LogFileLifeSpanInSec", tc.seconds)
				tree.Set("Logs.LogFileLifeSpanInMB", tc.size)
				selected, err := tree.ToTomlString()
				require.NoError(t, err)
				body = []byte(selected)
			}
			path := filepath.Join(t.TempDir(), "ordinary-main.toml")
			require.NoError(t, os.WriteFile(path, body, 0600))

			app := cli.NewApp()
			app.Writer, app.ErrWriter = io.Discard, io.Discard
			app.Flags = getFlags()
			calls := 0
			app.Action = func(ctx *cli.Context) error {
				calls++
				log := &testscommon.LoggerStub{}
				cfg, err := readConfigs(ctx, log)
				require.NoError(t, err)
				require.Equal(t, path, cfg.ConfigurationPathsHolder.MainConfig)
				require.NoError(t, overridableConfig.OverrideConfigValues(cfg.PreferencesConfig.Preferences.OverridableConfigTomlValues, cfg))
				require.NoError(t, applyFlags(ctx, cfg, getFlagsConfig(ctx, log), log))
				require.EqualValues(t, tc.seconds, cfg.GeneralConfig.Logs.LogFileLifeSpanInSec)
				require.EqualValues(t, tc.size, cfg.GeneralConfig.Logs.LogFileLifeSpanInMB)

				var absent *ordinaryLogRotationConsumer
				require.NoError(t, configureLogLifetime(absent, cfg))
				consumer := &ordinaryLogRotationConsumer{}
				require.NoError(t, configureLogLifetime(consumer, cfg))
				require.Equal(t, 1, consumer.calls)
				require.Equal(t, time.Second*time.Duration(tc.seconds), consumer.duration)
				require.Equal(t, uint64(tc.size), consumer.size)

				unavailable := errors.New("ordinary rotation unavailable")
				failing := &ordinaryLogRotationConsumer{err: unavailable}
				require.ErrorIs(t, configureLogLifetime(failing, cfg), unavailable)
				require.Equal(t, 1, failing.calls)
				require.Equal(t, consumer.duration, failing.duration)
				require.Equal(t, consumer.size, failing.size)
				return nil
			}
			require.NoError(t, app.Run([]string{"ordinary-log-config", "--" + configurationFile.Name, path}))
			require.Equal(t, 1, calls)
			after, err := os.ReadFile(path)
			require.NoError(t, err)
			require.Equal(t, body, after)
		})
	}
}
