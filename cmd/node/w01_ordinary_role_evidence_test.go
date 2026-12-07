package main

import (
	"fmt"
	"os"
	"path/filepath"
	"testing"
	"time"

	commonFactory "github.com/multiversx/mx-chain-go/common/factory"
	"github.com/multiversx/mx-chain-go/config"
	"github.com/multiversx/mx-chain-go/config/overridableConfig"
	logger "github.com/multiversx/mx-chain-logger-go"
	"github.com/stretchr/testify/require"
	"github.com/urfave/cli"
)

// This is a local boundary observer, not the file logger or a runtime role.
// It records the exact duration/size argument delivered by the native
// configuration consumer; the adapter never opens a log file.
type w01LogRotationEvidenceConsumer struct {
	calls    int
	duration time.Duration
	size     uint64
}

func (c *w01LogRotationEvidenceConsumer) ChangeFileLifeSpan(duration time.Duration, size uint64) error {
	c.calls++
	c.duration, c.size = duration, size
	return nil
}
func (c *w01LogRotationEvidenceConsumer) Close() error         { return nil }
func (c *w01LogRotationEvidenceConsumer) IsInterfaceNil() bool { return c == nil }

// w01OrdinaryRoleEvidence is an offline evidence-only projection for the
// existing native role loader test. Call it after the exact role's actual
// readConfigs, preference overrides and applyFlags, within the same receipt
// action. It supplies neither role identity nor selected/runtime authority;
// the existing sealed producer supplies those public identity fields.
// Nothing here starts a node or changes any selected configuration.
func w01OrdinaryRoleEvidence(cfg *config.Configs) (string, error) {
	if cfg == nil || cfg.GeneralConfig == nil {
		return "", fmt.Errorf("ordinary effective configuration unavailable")
	}
	general := cfg.GeneralConfig
	if general.GeneralSettings.StatusPollingIntervalSec <= 0 {
		return "", fmt.Errorf("ordinary status polling configuration unavailable")
	}
	address, err := commonFactory.NewPubkeyConverter(general.AddressPubkeyConverter)
	if err != nil {
		return "", fmt.Errorf("ordinary address converter unavailable")
	}
	validator, err := commonFactory.NewPubkeyConverter(general.ValidatorPubkeyConverter)
	if err != nil {
		return "", fmt.Errorf("ordinary validator converter unavailable")
	}
	rotation := &w01LogRotationEvidenceConsumer{}
	if err = configureLogLifetime(rotation, cfg); err != nil {
		return "", fmt.Errorf("ordinary log rotation consumer unavailable")
	}
	if rotation.calls != 1 || rotation.duration <= 0 || rotation.duration%time.Second != 0 || rotation.size == 0 {
		return "", fmt.Errorf("ordinary log rotation arguments unavailable")
	}
	return fmt.Sprintf(
		"ordinary_status_polling_interval_sec=%d ordinary_address_converter_length=%d ordinary_validator_converter_length=%d ordinary_db_lookup_enabled=%t ordinary_log_rotation_seconds=%d ordinary_log_rotation_megabytes=%d",
		general.GeneralSettings.StatusPollingIntervalSec, address.Len(), validator.Len(), general.DbLookupExtensions.Enabled, rotation.duration/time.Second, rotation.size,
	), nil
}

// These are independent ordinary fixtures, not a selected package or a
// simulated runtime role receipt. Exercise the actual native loader and
// ordinary flag processing before the public projection.
func TestQualSP219W01OrdinaryRoleEvidence(t *testing.T) {
	raw, err := os.ReadFile("config/config.toml")
	require.NoError(t, err)
	path := filepath.Join(t.TempDir(), "ordinary-main.toml")
	require.NoError(t, os.WriteFile(path, raw, 0600))

	for _, tc := range []struct {
		name     string
		mode     string
		override bool
		want     string
	}{
		{"default", "", false, "ordinary_status_polling_interval_sec=2 ordinary_address_converter_length=32 ordinary_validator_converter_length=96 ordinary_db_lookup_enabled=false ordinary_log_rotation_seconds=86400 ordinary_log_rotation_megabytes=1024"},
		{"lookup", "db-lookup-extension", false, "ordinary_status_polling_interval_sec=2 ordinary_address_converter_length=32 ordinary_validator_converter_length=96 ordinary_db_lookup_enabled=true ordinary_log_rotation_seconds=86400 ordinary_log_rotation_megabytes=1024"},
		{"preference_override", "", true, "ordinary_status_polling_interval_sec=2 ordinary_address_converter_length=32 ordinary_validator_converter_length=96 ordinary_db_lookup_enabled=false ordinary_log_rotation_seconds=3600 ordinary_log_rotation_megabytes=128"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			app := cli.NewApp()
			app.Flags = getFlags()
			invocations := 0
			app.Action = func(ctx *cli.Context) error {
				invocations++
				log := logger.GetOrCreate("qual-w01-ordinary-role-evidence")
				cfg, err := readConfigs(ctx, log)
				require.NoError(t, err)
				require.Equal(t, path, cfg.ConfigurationPathsHolder.MainConfig)
				require.NoError(t, overridableConfig.OverrideConfigValues(cfg.PreferencesConfig.Preferences.OverridableConfigTomlValues, cfg))
				require.NoError(t, applyFlags(ctx, cfg, getFlagsConfig(ctx, log), log))
				projected, err := w01OrdinaryRoleEvidence(cfg)
				require.NoError(t, err)
				require.Equal(t, tc.want, projected)
				t.Logf("offline ordinary fixture projection only: %s", projected)
				return nil
			}
			args := []string{"ordinary-role-evidence", "--config", path}
			if tc.override {
				prefs := []byte(`[Preferences]
OverridableConfigTomlValues = [
    { File = "config.toml", Path = "Logs.LogFileLifeSpanInSec", Value = 3600 },
    { File = "config.toml", Path = "Logs.LogFileLifeSpanInMB", Value = 128 }
]
`)
				prefsPath := filepath.Join(t.TempDir(), "ordinary-prefs.toml")
				require.NoError(t, os.WriteFile(prefsPath, prefs, 0600))
				args = append(args, "--"+configurationPreferencesFile.Name, prefsPath)
			}
			if tc.mode != "" {
				args = append(args, "--destination-shard-as-observer", "0", "--operation-mode", tc.mode)
			}
			require.NoError(t, app.Run(args))
			require.Equal(t, 1, invocations)
		})
	}
	after, err := os.ReadFile(path)
	require.NoError(t, err)
	require.Equal(t, raw, after)
}
