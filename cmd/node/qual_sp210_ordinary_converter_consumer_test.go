package main

import (
	"bytes"
	"encoding/hex"
	"os"
	"path/filepath"
	"strings"
	"testing"

	commonFactory "github.com/multiversx/mx-chain-go/common/factory"
	"github.com/multiversx/mx-chain-go/config/overridableConfig"
	logger "github.com/multiversx/mx-chain-logger-go"
	"github.com/stretchr/testify/require"
	"github.com/urfave/cli"
)

// The normal native CLI configuration supplies both actual converter factories.
// Exercise only public configuration and inert byte strings (not keys/accounts).
// No node, service, genesis, deployment or protected operation is instantiated.
func TestQualSP210OrdinaryConfiguredConverterConsumers(t *testing.T) {
	shipped, err := os.ReadFile("config/config.toml")
	require.NoError(t, err)
	path := filepath.Join(t.TempDir(), "ordinary-main.toml")
	require.NoError(t, os.WriteFile(path, shipped, 0600))

	app := cli.NewApp()
	app.Flags = getFlags()
	invocations := 0
	app.Action = func(ctx *cli.Context) error {
		invocations++
		log := logger.GetOrCreate("qual-ordinary-converter-consumers")
		cfg, err := readConfigs(ctx, log)
		require.NoError(t, err)
		require.Equal(t, path, cfg.ConfigurationPathsHolder.MainConfig)
		require.NoError(t, overridableConfig.OverrideConfigValues(cfg.PreferencesConfig.Preferences.OverridableConfigTomlValues, cfg))
		require.NoError(t, applyFlags(ctx, cfg, getFlagsConfig(ctx, log), log))

		addressConfig := cfg.GeneralConfig.AddressPubkeyConverter
		validatorConfig := cfg.GeneralConfig.ValidatorPubkeyConverter
		require.Equal(t, "bech32", addressConfig.Type)
		require.Equal(t, "erd", addressConfig.Hrp)
		require.Equal(t, 32, addressConfig.Length)
		require.Equal(t, "hex", validatorConfig.Type)
		require.Equal(t, 96, validatorConfig.Length)

		addressConverter, err := commonFactory.NewPubkeyConverter(addressConfig)
		require.NoError(t, err)
		validatorConverter, err := commonFactory.NewPubkeyConverter(validatorConfig)
		require.NoError(t, err)
		require.Equal(t, 32, addressConverter.Len())
		require.Equal(t, 96, validatorConverter.Len())

		addressBytes := bytes.Repeat([]byte{0x27}, 32)
		addressText, err := addressConverter.Encode(addressBytes)
		require.NoError(t, err)
		require.True(t, strings.HasPrefix(addressText, "erd1"))
		addressReadback, err := addressConverter.Decode(addressText)
		require.NoError(t, err)
		require.Equal(t, addressBytes, addressReadback)

		validatorBytes := bytes.Repeat([]byte{0x83}, 96)
		validatorText, err := validatorConverter.Encode(validatorBytes)
		require.NoError(t, err)
		require.Equal(t, hex.EncodeToString(validatorBytes), validatorText)
		validatorReadback, err := validatorConverter.Decode(validatorText)
		require.NoError(t, err)
		require.Equal(t, validatorBytes, validatorReadback)

		t.Logf("ordinary configured converter outputs: address=%s/%d bytes, validator=%s/%d bytes",
			addressConfig.Type, addressConverter.Len(), validatorConfig.Type, validatorConverter.Len())
		return nil
	}
	require.NoError(t, app.Run([]string{"ordinary-converter-consumers", "--config", path}))
	require.Equal(t, 1, invocations)
	after, err := os.ReadFile(path)
	require.NoError(t, err)
	require.Equal(t, shipped, after)
}
