package main

import (
	"encoding/json"
	"io"
	"math"
	"os"
	"path/filepath"
	"strconv"
	"testing"
	"time"

	"github.com/multiversx/mx-chain-go/common"
	"github.com/multiversx/mx-chain-go/common/chainparametersnotifier"
	"github.com/multiversx/mx-chain-go/common/enablers"
	"github.com/multiversx/mx-chain-go/common/forking"
	"github.com/multiversx/mx-chain-go/config/overridableConfig"
	"github.com/multiversx/mx-chain-go/consensus/round"
	"github.com/multiversx/mx-chain-go/epochStart/notifier"
	coreFactory "github.com/multiversx/mx-chain-go/factory/core"
	"github.com/multiversx/mx-chain-go/sharding"
	"github.com/multiversx/mx-chain-go/testscommon"
	consensusMocks "github.com/multiversx/mx-chain-go/testscommon/consensus"
	"github.com/stretchr/testify/require"
	"github.com/urfave/cli"
)

// Exercise the ordinary round-clock owner with the exact generated public
// inputs after the native loader/overrides/flags. Only a detached in-memory
// clock is used. No role is run, no header is published and no network or
// consensus service is created. The timestamps are test coordinates only.
func TestQualF3SP219GeneratedRoundClockConsumer(t *testing.T) {
	manifestPath := os.Getenv("W01_PUBLIC_ROLE_MANIFEST")
	expected := os.Getenv("W01_PUBLIC_ROLE_MANIFEST_SHA256")
	if manifestPath == "" && expected == "" {
		t.Skip("explicit existing public package receipt required")
	}
	require.True(t, w01Hex64.MatchString(expected) && w01CanonicalRegular(manifestPath), "exact public manifest required")
	raw, err := os.ReadFile(manifestPath)
	require.True(t, err == nil && w01Digest(raw) == expected, "public manifest digest mismatch")
	var pkg w01PublicPackage
	require.True(t, json.Unmarshal(raw, &pkg) == nil && pkg.MemberCount == len(pkg.Members) && w01Hex64.MatchString(pkg.Native.SHA256), "public manifest identity incomplete")
	require.NotEmpty(t, pkg.Roles)
	source, err := w01GitValue("rev-parse", "HEAD")
	require.NoError(t, err)
	tree, err := w01GitValue("rev-parse", "HEAD^{tree}")
	require.NoError(t, err)
	t.Logf("detached ordinary clock input: producer=%s/%s consumer=%s/%s manifest=%s", pkg.Node.Commit, pkg.Node.Tree, source, tree, expected)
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
				qualF3LoadedRoundClock(t, ctx)
				after, err := w01PublicConfigInputs(ctx, role, pkg)
				require.NoError(t, err)
				require.Equal(t, before, after)
				return nil
			}
			require.True(t, app.Run(role.Argv[3:]) == nil, "ordinary CLI action failed")
			require.Equal(t, 1, calls)
		})
	}
	after, err := os.ReadFile(manifestPath)
	require.True(t, err == nil && w01Digest(after) == expected, "public manifest changed")
}

// Use the same ordinary component join on the unchanged shipped public
// inputs, without requiring a generated package in ordinary CI.
func TestQualF3SP219ShippedRoundClockConsumer(t *testing.T) {
	app := cli.NewApp()
	app.Writer, app.ErrWriter = io.Discard, io.Discard
	app.Flags = getFlags()
	calls := 0
	app.Action = func(ctx *cli.Context) error {
		calls++
		qualF3LoadedRoundClock(t, ctx)
		return nil
	}
	require.NoError(t, app.Run([]string{"ordinary-round-clock"}))
	require.Equal(t, 1, calls)
}

func qualF3LoadedRoundClock(t *testing.T, ctx *cli.Context) {
	t.Helper()
	// Expected values use the separate ordinary public TOML decoding path
	// before the native loader is called. Only timing values are observed.
	expectedParams := qualF3DecodeChainParams(t, ctx.GlobalString(configurationFile.Name))
	var epochInput struct {
		EnableEpochs struct{ SupernovaEnableEpoch uint32 }
	}
	qualF3DecodePublic(t, ctx.GlobalString(epochConfigurationFile.Name), &epochInput)
	var roundInput struct {
		RoundActivations map[string]struct{ Round string }
	}
	qualF3DecodePublic(t, ctx.GlobalString(roundConfigurationFile.Name), &roundInput)
	value, ok := roundInput.RoundActivations["SupernovaEnableRound"]
	require.True(t, ok)
	boundary, err := strconv.ParseUint(value.Round, 10, 64)
	require.NoError(t, err)
	require.Greater(t, boundary, uint64(1), "detached ordinary fixture needs a pre-boundary round")
	require.NotEmpty(t, expectedParams)
	initial := expectedParams[0]
	active := initial
	for _, row := range expectedParams {
		if row.EnableEpoch <= epochInput.EnableEpochs.SupernovaEnableEpoch {
			active = row
		}
	}
	require.Equal(t, uint32(0), initial.EnableEpoch)
	require.Positive(t, initial.RoundDuration)
	require.Positive(t, active.RoundDuration)
	require.NotEqual(t, initial.RoundDuration, active.RoundDuration)

	log := &testscommon.LoggerStub{}
	cfg, err := readConfigs(ctx, log, ctx.GlobalString(drwaStartupRecord.Name) != "")
	require.True(t, err == nil, "ordinary native loader failed")
	require.NoError(t, overridableConfig.OverrideConfigValues(cfg.PreferencesConfig.Preferences.OverridableConfigTomlValues, cfg))
	require.NoError(t, applyFlags(ctx, cfg, getFlagsConfig(ctx, log), log))
	epochs, err := enablers.NewEnableEpochsHandler(cfg.EpochConfig.EnableEpochs, forking.NewGenericEpochNotifier())
	require.NoError(t, err)
	rounds, err := enablers.NewEnableRoundsHandler(*cfg.RoundConfig, forking.NewGenericRoundNotifier())
	require.NoError(t, err)
	holder, err := sharding.NewChainParametersHolder(sharding.ArgsChainParametersHolder{
		EpochStartEventNotifier: notifier.NewEpochStartSubscriptionHandler(),
		ChainParameters:         cfg.GeneralConfig.GeneralSettings.ChainParametersByEpoch,
		ChainParametersNotifier: chainparametersnotifier.NewChainParametersNotifier(),
	})
	require.NoError(t, err)
	// These are the existing core-factory selection and round-clock owner.
	genesisParams, err := holder.ChainParametersForEpoch(0)
	require.NoError(t, err)
	require.Equal(t, initial.RoundDuration, genesisParams.RoundDuration)
	initialDuration := time.Duration(genesisParams.RoundDuration) * time.Millisecond
	require.LessOrEqual(t, boundary, uint64(math.MaxInt64/initialDuration.Nanoseconds()), "detached timing coordinate overflow")
	activeDuration, err := coreFactory.ConfiguredSupernovaRoundDuration(epochs, holder)
	require.NoError(t, err)
	require.Equal(t, time.Duration(active.RoundDuration)*time.Millisecond, activeDuration)
	require.Equal(t, epochInput.EnableEpochs.SupernovaEnableEpoch, epochs.GetActivationEpoch(common.SupernovaFlag))
	require.Equal(t, boundary, rounds.GetActivationRound(common.SupernovaRoundFlag))

	genesis := time.Unix(1000, 0) // detached coordinate, never the package clock/window
	transition := genesis.Add(time.Duration(boundary) * initialDuration)
	clock := genesis.Add(initialDuration)
	rnd, err := round.NewRound(round.ArgsRound{
		GenesisTimeStamp: genesis, SupernovaGenesisTimeStamp: transition, CurrentTimeStamp: clock,
		RoundTimeDuration: initialDuration, SupernovaTimeDuration: activeDuration,
		StartRound: 0, SupernovaStartRound: int64(boundary), EnableRoundsHandler: rounds,
		SyncTimer: &consensusMocks.SyncTimerMock{CurrentTimeCalled: func() time.Time { return clock }},
	})
	require.NoError(t, err)
	require.Equal(t, initialDuration, rnd.TimeDurationForRound(boundary-1))
	require.Equal(t, activeDuration, rnd.TimeDurationForRound(boundary))
	require.Equal(t, int64(1), rnd.Index())
	require.Equal(t, initialDuration, rnd.TimeDuration())
	require.Equal(t, uint64(transition.UnixMilli()), rnd.GetTimeStampForRound(boundary))
	clock = transition.Add(2 * activeDuration)
	rnd.UpdateRound(genesis, clock)
	require.Equal(t, int64(boundary+2), rnd.Index())
	require.Equal(t, int64(boundary+2), rnd.IndexForCurrentTime())
	require.Equal(t, activeDuration, rnd.TimeDuration())
	require.Equal(t, uint64(clock.UnixMilli()), rnd.GetTimeStampForRound(boundary+2))
	t.Logf("ordinary round-clock duration ms: initial=%d selected=%d", initialDuration.Milliseconds(), activeDuration.Milliseconds())
}
