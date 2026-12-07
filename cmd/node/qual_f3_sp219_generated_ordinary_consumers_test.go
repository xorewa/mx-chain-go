package main

import (
	"encoding/json"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"

	"github.com/multiversx/mx-chain-core-go/data/block"
	"github.com/multiversx/mx-chain-go/common"
	"github.com/multiversx/mx-chain-go/common/chainparametersnotifier"
	"github.com/multiversx/mx-chain-go/common/enablers"
	"github.com/multiversx/mx-chain-go/common/forking"
	commonMock "github.com/multiversx/mx-chain-go/common/mock"
	"github.com/multiversx/mx-chain-go/config"
	"github.com/multiversx/mx-chain-go/config/overridableConfig"
	"github.com/multiversx/mx-chain-go/epochStart/notifier"
	"github.com/multiversx/mx-chain-go/sharding"
	"github.com/multiversx/mx-chain-go/statusHandler"
	"github.com/multiversx/mx-chain-go/testscommon"
	toml "github.com/pelletier/go-toml/v2"
	"github.com/stretchr/testify/require"
	"github.com/urfave/cli"
)

// This exercises ordinary, local configuration consumers of the native CLI
// result: the real chain-parameter holder and status metrics subscriber, and
// the gas-schedule notification owner. The expected values are decoded from
// the public inputs separately, before calling the native loader. No role is
// executed, no keys are opened, and no header is submitted to a node.
func TestQualF3SP219GeneratedOrdinaryConsumers(t *testing.T) {
	manifestPath := os.Getenv("W01_PUBLIC_ROLE_MANIFEST")
	expected := os.Getenv("W01_PUBLIC_ROLE_MANIFEST_SHA256")
	if manifestPath == "" && expected == "" {
		t.Skip("explicit existing public package receipt required")
	}
	require.True(t, w01Hex64.MatchString(expected) && w01CanonicalRegular(manifestPath), "exact public manifest required")
	raw, err := os.ReadFile(manifestPath)
	require.True(t, err == nil && w01Digest(raw) == expected, "public manifest digest mismatch")
	var pkg w01PublicPackage
	require.True(t, json.Unmarshal(raw, &pkg) == nil, "public manifest decoding failed")
	require.True(t, pkg.MemberCount == len(pkg.Members) && w01Hex64.MatchString(pkg.Native.SHA256), "public manifest identity incomplete")
	require.NotEmpty(t, pkg.Roles)
	source, err := w01GitValue("rev-parse", "HEAD")
	require.NoError(t, err)
	tree, err := w01GitValue("rev-parse", "HEAD^{tree}")
	require.NoError(t, err)
	t.Logf("detached ordinary data: producer=%s/%s consumer=%s/%s manifest=%s", pkg.Node.Commit, pkg.Node.Tree, source, tree, expected)
	original, err := os.Getwd()
	require.NoError(t, err)
	t.Cleanup(func() { require.True(t, os.Chdir(original) == nil, "ordinary probe directory restoration failed") })
	seen := map[string]bool{}
	for _, role := range pkg.Roles {
		require.True(t, w01RoleID.MatchString(role.ID) && !seen[role.ID], "invalid role identity")
		seen[role.ID] = true
		t.Run(role.ID, func(t *testing.T) {
			require.True(t, role.CWD == filepath.Join(pkg.PackageRoot, "node"), "public role directory mismatch")
			require.True(t, len(role.Argv) >= 4 && role.Argv[0] == "nice" && role.Argv[3] == "./node", "public role command shape unavailable")
			require.True(t, os.Chdir(role.CWD) == nil, "public role directory unavailable")
			app := cli.NewApp()
			app.Writer, app.ErrWriter = io.Discard, io.Discard
			app.Flags = getFlags()
			calls := 0
			app.Action = func(ctx *cli.Context) error {
				calls++
				mode := ctx.GlobalString(operationMode.Name)
				require.True(t, mode == "" || mode == "db-lookup-extension")
				require.Empty(t, ctx.GlobalString(importDbDirectory.Name))
				before, err := w01PublicConfigInputs(ctx, role, pkg)
				require.NoError(t, err)
				configPath := func(flag string) string {
					path := ctx.GlobalString(flag)
					if !filepath.IsAbs(path) {
						path = filepath.Join(role.CWD, path)
					}
					return filepath.Clean(path)
				}
				gasDir := configPath(gasScheduleConfigurationDirectory.Name)
				require.True(t, gasDir == filepath.Join(pkg.PackageRoot, "node", "config", "gasSchedules"), "unexpected ordinary gas directory")
				expectedParams := qualF3DecodeChainParams(t, configPath(configurationFile.Name))
				var epochInput struct {
					GasSchedule config.GasScheduleConfig
				}
				qualF3DecodePublic(t, configPath(epochConfigurationFile.Name), &epochInput)
				require.NotEmpty(t, expectedParams)
				require.NotEmpty(t, epochInput.GasSchedule.GasScheduleByEpochs)
				expectedGas := map[uint32]map[string]map[string]uint64{}
				for _, item := range epochInput.GasSchedule.GasScheduleByEpochs {
					require.True(t, filepath.Base(item.FileName) == item.FileName && filepath.Ext(item.FileName) == ".toml", "unexpected gas file name")
					path := filepath.Join(gasDir, item.FileName)
					member, ok := pkg.Members["node/config/gasSchedules/"+item.FileName]
					require.True(t, ok && w01VerifyPublicMember(path, member), "gas member identity unavailable")
					require.NotContains(t, expectedGas, item.StartEpoch)
					var schedule map[string]map[string]uint64
					qualF3DecodePublic(t, path, &schedule)
					require.NotEmpty(t, schedule)
					expectedGas[item.StartEpoch] = schedule
				}
				log := &testscommon.LoggerStub{}
				cfg, err := readConfigs(ctx, log, ctx.GlobalString(drwaStartupRecord.Name) != "")
				require.True(t, err == nil, "ordinary native loader failed")
				require.NoError(t, overridableConfig.OverrideConfigValues(cfg.PreferencesConfig.Preferences.OverridableConfigTomlValues, cfg))
				require.NoError(t, applyFlags(ctx, cfg, getFlagsConfig(ctx, log), log))
				require.Equal(t, expectedParams, cfg.GeneralConfig.GeneralSettings.ChainParametersByEpoch)
				require.Equal(t, epochInput.GasSchedule, cfg.EpochConfig.GasSchedule)
				qualF3OrdinaryLoadedConsumers(t, cfg, expectedParams, expectedGas)
				after, err := w01PublicConfigInputs(ctx, role, pkg)
				require.NoError(t, err)
				require.Equal(t, before, after)
				for _, item := range epochInput.GasSchedule.GasScheduleByEpochs {
					require.True(t, w01VerifyPublicMember(filepath.Join(gasDir, item.FileName), pkg.Members["node/config/gasSchedules/"+item.FileName]), "gas member changed")
				}
				return nil
			}
			require.True(t, app.Run(role.Argv[3:]) == nil, "ordinary CLI action failed")
			require.Equal(t, 1, calls)
		})
	}
	after, err := os.ReadFile(manifestPath)
	require.True(t, err == nil && w01Digest(after) == expected, "public manifest changed")
}

// The native distribution uses legacy TOML multiline inline tables elsewhere
// in the main file. The independent TOML 1.0 decoder is applied only to the
// named public chain-parameter table, not to those unrelated legacy fields.
// The actual native loader still receives the complete, unchanged file.
func qualF3DecodeChainParams(t *testing.T, path string) []config.ChainParametersByEpochConfig {
	t.Helper()
	raw, err := os.ReadFile(path)
	require.True(t, err == nil, "ordinary public main input unreadable")
	var lines []string
	inGeneral, inTable, complete := false, false, false
	for _, line := range strings.Split(string(raw), "\n") {
		trimmed := strings.TrimSpace(line)
		if inTable {
			lines = append(lines, line)
			if trimmed == "]" {
				inTable, complete = false, true
			}
			continue
		}
		if strings.HasPrefix(trimmed, "[") {
			inGeneral = trimmed == "[GeneralSettings]"
		}
		if inGeneral && strings.HasPrefix(trimmed, "ChainParametersByEpoch = [") {
			require.False(t, complete, "duplicate ordinary chain-parameter table")
			inTable = true
			lines = append(lines, line)
		}
	}
	require.True(t, complete && !inTable, "ordinary chain-parameter table unavailable")
	var table struct {
		ChainParametersByEpoch []config.ChainParametersByEpochConfig
	}
	require.True(t, toml.Unmarshal([]byte(strings.Join(lines, "\n")), &table) == nil, "ordinary chain-parameter table decoding failed")
	require.NotEmpty(t, table.ChainParametersByEpoch)
	return table.ChainParametersByEpoch
}

func qualF3DecodePublic(t *testing.T, path string, out interface{}) {
	t.Helper()
	raw, err := os.ReadFile(path)
	require.True(t, err == nil, "ordinary public input unreadable")
	require.True(t, toml.Unmarshal(raw, out) == nil, "ordinary public input decoding failed")
}

func qualF3OrdinaryLoadedConsumers(t *testing.T, cfg *config.Configs, expectedParams []config.ChainParametersByEpochConfig, expectedGas map[uint32]map[string]map[string]uint64) {
	t.Helper()
	epochs, rounds := forking.NewGenericEpochNotifier(), forking.NewGenericRoundNotifier()
	t.Cleanup(epochs.UnRegisterAll)
	t.Cleanup(rounds.UnRegisterAll)
	epochFlags, err := enablers.NewEnableEpochsHandler(cfg.EpochConfig.EnableEpochs, epochs)
	require.NoError(t, err)
	roundFlags, err := enablers.NewEnableRoundsHandler(*cfg.RoundConfig, rounds)
	require.NoError(t, err)
	status, err := statusHandler.NewStatusMetrics(epochFlags, roundFlags)
	require.NoError(t, err)
	metrics, err := statusHandler.NewChainParamsMetricsHandler(status)
	require.NoError(t, err)
	events := notifier.NewEpochStartSubscriptionHandler()
	paramsNotifier := chainparametersnotifier.NewChainParametersNotifier()
	t.Cleanup(paramsNotifier.UnRegisterAll)
	holder, err := sharding.NewChainParametersHolder(sharding.ArgsChainParametersHolder{
		EpochStartEventNotifier: events, ChainParameters: cfg.GeneralConfig.GeneralSettings.ChainParametersByEpoch, ChainParametersNotifier: paramsNotifier,
	})
	require.NoError(t, err)
	t.Cleanup(func() { events.UnregisterHandler(holder) })
	paramsNotifier.RegisterNotifyHandler(metrics)
	gas, err := forking.NewGasScheduleNotifier(forking.ArgsNewGasScheduleNotifier{
		GasScheduleConfig: cfg.EpochConfig.GasSchedule, ConfigDir: cfg.ConfigurationPathsHolder.GasScheduleDirectoryName,
		EpochNotifier: epochs, WasmVMChangeLocker: &sync.RWMutex{},
	})
	require.NoError(t, err)
	t.Cleanup(gas.UnRegisterAll)
	var observed map[string]map[string]uint64
	gas.RegisterNotifyHandler(&commonMock.GasScheduleSubscribeHandlerStub{
		GasScheduleChangeCalled: func(schedule map[string]map[string]uint64) { observed = schedule },
	})
	for _, epoch := range []uint32{0, 1, 2, 3} {
		t.Run(fmt.Sprintf("epoch_%d", epoch), func(t *testing.T) {
			var want config.ChainParametersByEpochConfig
			for _, item := range expectedParams {
				if item.EnableEpoch <= epoch && item.EnableEpoch >= want.EnableEpoch {
					want = item
				}
			}
			var gasEpoch uint32
			for at := range expectedGas {
				if at <= epoch && at >= gasEpoch {
					gasEpoch = at
				}
			}
			require.Contains(t, expectedGas, gasEpoch)
			hdr := &block.MetaBlock{Epoch: epoch}
			events.NotifyAll(hdr)
			epochs.CheckEpoch(hdr)
			require.Equal(t, want, holder.CurrentChainParameters())
			require.Equal(t, want, paramsNotifier.CurrentChainParameters())
			got, err := status.StatusMetricsMapWithoutP2P()
			require.NoError(t, err)
			require.Equal(t, uint64(want.RoundsPerEpoch), got[common.MetricRoundsPerEpoch])
			require.Equal(t, want.RoundDuration, got[common.MetricRoundDuration])
			require.Equal(t, uint64(want.ShardConsensusGroupSize), got[common.MetricShardConsensusGroupSize])
			require.Equal(t, uint64(want.MetachainConsensusGroupSize), got[common.MetricMetaConsensusGroupSize])
			require.Equal(t, uint64(want.ShardMinNumNodes), got[common.MetricNumNodesPerShard])
			require.Equal(t, uint64(want.MetachainMinNumNodes), got[common.MetricNumMetachainNodes])
			require.Equal(t, expectedGas[gasEpoch], gas.LatestGasScheduleCopy())
			require.Equal(t, expectedGas[gasEpoch], observed)
			t.Logf("ordinary selected input consumers: chain epoch=%d, round duration=%d, rounds per epoch=%d, gas epoch=%d", want.EnableEpoch, want.RoundDuration, want.RoundsPerEpoch, gasEpoch)
		})
	}
}

// Always exercise the same ordinary consumer join on unchanged public
// distribution inputs, including on CI without selected offline artifacts.
func TestQualF3SP219ShippedOrdinaryConsumers(t *testing.T) {
	expectedParams := qualF3DecodeChainParams(t, "config/config.toml")
	var epochInput struct {
		GasSchedule config.GasScheduleConfig
	}
	qualF3DecodePublic(t, "config/enableEpochs.toml", &epochInput)
	expectedGas := map[uint32]map[string]map[string]uint64{}
	for _, item := range epochInput.GasSchedule.GasScheduleByEpochs {
		require.True(t, filepath.Base(item.FileName) == item.FileName)
		var schedule map[string]map[string]uint64
		qualF3DecodePublic(t, filepath.Join("config", "gasSchedules", item.FileName), &schedule)
		require.NotEmpty(t, schedule)
		require.NotContains(t, expectedGas, item.StartEpoch)
		expectedGas[item.StartEpoch] = schedule
	}
	require.NotEmpty(t, expectedParams)
	require.NotEmpty(t, expectedGas)
	app := cli.NewApp()
	app.Writer, app.ErrWriter = io.Discard, io.Discard
	app.Flags = getFlags()
	calls := 0
	app.Action = func(ctx *cli.Context) error {
		calls++
		log := &testscommon.LoggerStub{}
		cfg, err := readConfigs(ctx, log)
		require.NoError(t, err)
		require.NoError(t, overridableConfig.OverrideConfigValues(cfg.PreferencesConfig.Preferences.OverridableConfigTomlValues, cfg))
		require.NoError(t, applyFlags(ctx, cfg, getFlagsConfig(ctx, log), log))
		require.Equal(t, expectedParams, cfg.GeneralConfig.GeneralSettings.ChainParametersByEpoch)
		require.Equal(t, epochInput.GasSchedule, cfg.EpochConfig.GasSchedule)
		qualF3OrdinaryLoadedConsumers(t, cfg, expectedParams, expectedGas)
		return nil
	}
	require.NoError(t, app.Run([]string{"ordinary-config-consumers"}))
	require.Equal(t, 1, calls)
}
