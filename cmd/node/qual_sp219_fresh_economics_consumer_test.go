package main

import (
	"encoding/json"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"testing"

	"github.com/multiversx/mx-chain-core-go/core"
	"github.com/multiversx/mx-chain-core-go/core/versioning"
	"github.com/multiversx/mx-chain-core-go/data/block"
	"github.com/multiversx/mx-chain-go/common/chainparametersnotifier"
	"github.com/multiversx/mx-chain-go/common/enablers"
	commonFactory "github.com/multiversx/mx-chain-go/common/factory"
	"github.com/multiversx/mx-chain-go/common/forking"
	"github.com/multiversx/mx-chain-go/config"
	"github.com/multiversx/mx-chain-go/config/overridableConfig"
	"github.com/multiversx/mx-chain-go/epochStart/notifier"
	"github.com/multiversx/mx-chain-go/process/economics"
	"github.com/multiversx/mx-chain-go/sharding"
	"github.com/multiversx/mx-chain-go/testscommon"
	"github.com/stretchr/testify/require"
	"github.com/urfave/cli"
)

// W01: the native role loader's economics object is consumed by the same
// native economics and API constructors used by factory/core. This is an
// offline ordinary configuration observation, not role execution or fee
// enforcement qualification. Expected values come from a separate TOML
// decoder reading the unchanged named public input.
func TestQualSP219FreshGeneratedEconomicsConsumer(t *testing.T) {
	path := os.Getenv("W01_PUBLIC_ROLE_MANIFEST")
	digest := os.Getenv("W01_PUBLIC_ROLE_MANIFEST_SHA256")
	if path == "" && digest == "" {
		t.Skip("explicit existing public package receipt required")
	}
	require.True(t, w01Hex64.MatchString(digest) && w01CanonicalRegular(path))
	raw, err := os.ReadFile(path)
	require.NoError(t, err)
	require.Equal(t, digest, w01Digest(raw))
	var pkg w01PublicPackage
	require.NoError(t, json.Unmarshal(raw, &pkg))
	require.Equal(t, len(pkg.Members), pkg.MemberCount)
	require.True(t, w01Hex64.MatchString(pkg.Native.SHA256))
	require.NotEmpty(t, pkg.Roles)

	original, err := os.Getwd()
	require.NoError(t, err)
	t.Cleanup(func() { require.NoError(t, os.Chdir(original)) })
	seen := map[string]bool{}
	for _, role := range pkg.Roles {
		require.True(t, w01RoleID.MatchString(role.ID))
		require.False(t, seen[role.ID])
		seen[role.ID] = true
		t.Run(role.ID, func(t *testing.T) {
			require.Equal(t, filepath.Join(pkg.PackageRoot, "node"), role.CWD)
			require.GreaterOrEqual(t, len(role.Argv), 4)
			require.Equal(t, "./node", role.Argv[3])
			require.NoError(t, os.Chdir(role.CWD))
			app := cli.NewApp()
			app.Writer, app.ErrWriter = io.Discard, io.Discard
			app.Flags = getFlags()
			calls := 0
			app.Action = func(ctx *cli.Context) error {
				calls++
				before, err := w01PublicConfigInputs(ctx, role, pkg)
				require.NoError(t, err)
				mode := ctx.GlobalString(operationMode.Name)
				require.True(t, mode == "" || mode == "db-lookup-extension")
				require.Empty(t, ctx.GlobalString(importDbDirectory.Name))
				qualSP219FreshEconomicsFromCLI(t, ctx)
				after, err := w01PublicConfigInputs(ctx, role, pkg)
				require.NoError(t, err)
				require.Equal(t, before, after)
				return nil
			}
			require.NoError(t, app.Run(role.Argv[3:]))
			require.Equal(t, 1, calls)
		})
	}
	after, err := os.ReadFile(path)
	require.NoError(t, err)
	require.Equal(t, raw, after)
}

// The unchanged shipped distribution exercises the same join on every
// ordinary package test run, without requiring a separate generated seal.
func TestQualSP219FreshShippedEconomicsConsumer(t *testing.T) {
	app := cli.NewApp()
	app.Writer, app.ErrWriter = io.Discard, io.Discard
	app.Flags = getFlags()
	calls := 0
	app.Action = func(ctx *cli.Context) error {
		calls++
		qualSP219FreshEconomicsFromCLI(t, ctx)
		return nil
	}
	require.NoError(t, app.Run([]string{"ordinary-economics"}))
	require.Equal(t, 1, calls)
}

func qualSP219FreshEconomicsFromCLI(t *testing.T, ctx *cli.Context) {
	t.Helper()
	var expected config.EconomicsConfig
	qualF3DecodePublic(t, ctx.GlobalString(configurationEconomicsFile.Name), &expected)
	log := &testscommon.LoggerStub{}
	cfg, err := readConfigs(ctx, log, ctx.GlobalString(drwaStartupRecord.Name) != "")
	require.NoError(t, err)
	require.NoError(t, overridableConfig.OverrideConfigValues(cfg.PreferencesConfig.Preferences.OverridableConfigTomlValues, cfg))
	require.NoError(t, applyFlags(ctx, cfg, getFlagsConfig(ctx, log), log))
	require.Equal(t, &expected, cfg.EconomicsConfig)

	epochs := forking.NewGenericEpochNotifier()
	t.Cleanup(epochs.UnRegisterAll)
	flags, err := enablers.NewEnableEpochsHandler(cfg.EpochConfig.EnableEpochs, epochs)
	require.NoError(t, err)
	params, err := sharding.NewChainParametersHolder(sharding.ArgsChainParametersHolder{
		EpochStartEventNotifier: notifier.NewEpochStartSubscriptionHandler(),
		ChainParameters:         cfg.GeneralConfig.GeneralSettings.ChainParametersByEpoch,
		ChainParametersNotifier: chainparametersnotifier.NewChainParametersNotifier(),
	})
	require.NoError(t, err)
	address, err := commonFactory.NewPubkeyConverter(cfg.GeneralConfig.AddressPubkeyConverter)
	require.NoError(t, err)
	validator, err := commonFactory.NewPubkeyConverter(cfg.GeneralConfig.ValidatorPubkeyConverter)
	require.NoError(t, err)
	nodes, err := sharding.NewNodesSetup(*cfg.NodesConfig, params, address, validator, cfg.GeneralConfig.GeneralSettings.GenesisMaxNumberOfShards)
	require.NoError(t, err)
	coordinator, err := sharding.NewMultiShardCoordinator(nodes.NumberOfShards(), 0)
	require.NoError(t, err)
	owner, err := economics.NewEconomicsData(economics.ArgsNewEconomicsData{
		Economics: cfg.EconomicsConfig, ChainParamsHandler: params, EpochNotifier: epochs,
		EnableEpochsHandler: flags, TxVersionChecker: versioning.NewTxVersionChecker(cfg.GeneralConfig.GeneralSettings.MinTransactionVersion),
		PubkeyConverter: address, ShardCoordinator: coordinator,
	})
	require.NoError(t, err)
	apiOwner, err := economics.NewAPIEconomicsData(owner)
	require.NoError(t, err)
	require.NotEmpty(t, expected.FeeSettings.GasLimitSettings)
	require.NotEmpty(t, expected.RewardsSettings.RewardsConfigByEpoch)

	decimal := func(value string) uint64 {
		n, parseErr := strconv.ParseUint(value, 10, 64)
		require.NoError(t, parseErr)
		return n
	}
	require.Equal(t, expected.GlobalSettings.GenesisTotalSupply, apiOwner.GenesisTotalSupply().String())
	require.Equal(t, decimal(expected.FeeSettings.MinGasPrice), apiOwner.MinGasPrice())
	require.Equal(t, decimal(expected.FeeSettings.GasPerDataByte), apiOwner.GasPerDataByte())
	// Evaluate the configured change points and their preceding epoch, not
	// a hard-coded assumption about the number or location of transitions.
	points := map[uint32]bool{0: true}
	addPoint := func(at uint32) {
		points[at] = true
		if at > 0 {
			points[at-1] = true
		}
	}
	for _, row := range expected.FeeSettings.GasLimitSettings {
		addPoint(row.EnableEpoch)
	}
	for _, row := range expected.RewardsSettings.RewardsConfigByEpoch {
		addPoint(row.EpochEnable)
		if row.EpochEnable < ^uint32(0) {
			points[row.EpochEnable+1] = true
		}
	}
	// Notify in ascending order, as the real owner is an epoch subscriber.
	ordered := make([]uint32, 0, len(points))
	for epoch := range points {
		ordered = append(ordered, epoch)
	}
	sort.Slice(ordered, func(i, j int) bool { return ordered[i] < ordered[j] })
	for _, epoch := range ordered {
		t.Run(fmt.Sprintf("epoch_%d", epoch), func(t *testing.T) {
			var fee config.GasLimitSetting
			feeFound := false
			for _, row := range expected.FeeSettings.GasLimitSettings {
				if row.EnableEpoch <= epoch && (!feeFound || row.EnableEpoch > fee.EnableEpoch) {
					fee, feeFound = row, true
				}
			}
			var reward config.EpochRewardSettings
			rewardFound := false
			for _, row := range expected.RewardsSettings.RewardsConfigByEpoch {
				// Inherited rewards are calculated for the preceding epoch
				// at a transition; the genesis row is the initial default.
				if (row.EpochEnable == 0 || row.EpochEnable < epoch) && (!rewardFound || row.EpochEnable > reward.EpochEnable) {
					reward, rewardFound = row, true
				}
			}
			require.True(t, feeFound && rewardFound)
			epochs.CheckEpoch(&block.Header{Epoch: epoch})
			require.Equal(t, decimal(fee.MinGasLimit), apiOwner.MinGasLimit())
			require.Equal(t, decimal(fee.MaxGasLimitPerTx), apiOwner.MaxGasLimitPerTx())
			require.Equal(t, decimal(fee.MaxGasLimitPerBlock), apiOwner.MaxGasLimitPerBlock(0))
			require.Equal(t, decimal(fee.MaxGasLimitPerMetaBlock), apiOwner.MaxGasLimitPerBlock(core.MetachainShardId))
			require.Equal(t, decimal(fee.MaxGasLimitPerMiniBlock), apiOwner.MaxGasLimitPerMiniBlock(0))
			require.Equal(t, decimal(fee.MaxGasLimitPerMetaMiniBlock), apiOwner.MaxGasLimitPerMiniBlock(core.MetachainShardId))
			require.Equal(t, reward.LeaderPercentage, apiOwner.LeaderPercentage())
			require.Equal(t, reward.DeveloperPercentage, apiOwner.DeveloperPercentage())
			require.Equal(t, reward.ProtocolSustainabilityPercentage, apiOwner.ProtocolSustainabilityPercentage())
			require.Equal(t, reward.TopUpGradientPoint, apiOwner.RewardsTopUpGradientPoint().String())
			require.Equal(t, reward.TopUpFactor, apiOwner.RewardsTopUpFactor())
			require.Equal(t, reward.EcosystemGrowthPercentage, apiOwner.EcosystemGrowthPercentageInEpoch(epoch))
			require.Equal(t, reward.GrowthDividendPercentage, apiOwner.GrowthDividendPercentageInEpoch(epoch))
		})
	}
}
