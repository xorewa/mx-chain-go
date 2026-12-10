package main

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"testing"

	nativeCore "github.com/multiversx/mx-chain-core-go/core"
	"github.com/multiversx/mx-chain-go/common"
	"github.com/multiversx/mx-chain-go/common/enablers"
	"github.com/multiversx/mx-chain-go/common/forking"
	"github.com/multiversx/mx-chain-go/config"
	"github.com/multiversx/mx-chain-go/config/overridableConfig"
	coreFactory "github.com/multiversx/mx-chain-go/factory/core"
	"github.com/multiversx/mx-chain-go/statusHandler"
	"github.com/multiversx/mx-chain-go/testscommon"
	"github.com/pelletier/go-toml"
	"github.com/stretchr/testify/require"
	"github.com/urfave/cli"
)

// SP2-10 E05 / FA-02 (Part A L597–642, Plan L474, tracker L36).
// Replay only the public configuration of the explicitly selected sealed D16
// package through this checkout's owning loader. Its manifest's native source
// may be older than this checkout: this is offline readback, not a claim that
// the selected source or the old binary has run, nor an admission.
func TestQualSP210D16GeneratedRoleEffectiveE05(t *testing.T) {
	manifest, expected := os.Getenv("DRWA_SP210_D16_MANIFEST"), os.Getenv("DRWA_SP210_D16_MANIFEST_SHA256")
	if manifest == "" && expected == "" {
		t.Skip("explicit sealed public D16 configuration required")
	}
	require.True(t, w01Hex64.MatchString(expected) && w01CanonicalRegular(manifest), "exact manifest required")
	raw, err := os.ReadFile(manifest)
	require.True(t, err == nil && w01Digest(raw) == expected, "manifest identity mismatch")
	var pkg w01PublicPackage
	require.NoError(t, json.Unmarshal(raw, &pkg))
	require.Equal(t, pkg.MemberCount, len(pkg.Members))
	require.True(t, w01Hex64.MatchString(pkg.Native.SHA256))
	require.Equal(t, 40, len(pkg.Node.Commit))
	require.Equal(t, 40, len(pkg.Node.Tree))
	require.Len(t, pkg.Roles, 12) // selected attempt-3 roster: 8 validators, 4 observers
	root, err := filepath.EvalSymlinks(pkg.PackageRoot)
	require.True(t, err == nil && root == pkg.PackageRoot && filepath.IsAbs(root), "canonical package root required")
	overlay := filepath.Join(root, "node/config/drwa.toml")
	member, ok := pkg.Members["node/config/drwa.toml"]
	require.True(t, ok && w01VerifyPublicMember(overlay, member), "sealed overlay mismatch")
	decoded, err := hex.DecodeString(member.SHA256)
	require.NoError(t, err)
	pin := [sha256.Size]byte(decoded)
	cwd, err := os.Getwd()
	require.NoError(t, err)
	defer func() { require.NoError(t, os.Chdir(cwd)) }()
	seen := make(map[string]bool, len(pkg.Roles))
	for _, role := range pkg.Roles {
		require.True(t, w01RoleID.MatchString(role.ID) && !seen[role.ID])
		seen[role.ID] = true
		t.Run(role.ID, func(t *testing.T) {
			require.Equal(t, filepath.Join(root, "node"), role.CWD)
			require.True(t, len(role.Argv) >= 4 && role.Argv[0] == "nice" && role.Argv[3] == "./node")
			require.NoError(t, os.Chdir(role.CWD))
			app := cli.NewApp()
			app.Writer, app.ErrWriter = io.Discard, io.Discard
			app.Flags = getFlags()
			calls := 0
			app.Action = func(ctx *cli.Context) error {
				calls++
				mode := ctx.GlobalString(operationMode.Name)
				require.True(t, mode == "" || mode == "db-lookup-extension")
				require.Empty(t, ctx.GlobalString(importDbDirectory.Name))
				require.NotEmpty(t, ctx.GlobalString(drwaStartupRecord.Name))
				require.Equal(t, overlay, ctx.GlobalString(drwaConfigurationFile.Name))
				before, err := w01PublicConfigInputs(ctx, role, pkg)
				require.NoError(t, err)
				log := &testscommon.LoggerStub{}
				cfg, err := readConfigs(ctx, log, true)
				require.True(t, err == nil, "native configured loader refused")
				require.NoError(t, overridableConfig.OverrideConfigValues(cfg.PreferencesConfig.Preferences.OverridableConfigTomlValues, cfg))
				require.NoError(t, applyFlags(ctx, cfg, getFlagsConfig(ctx, log), log))
				require.Equal(t, overlay, cfg.ConfigurationPathsHolder.DRWA)
				qualSP210D16CheckEffectiveE05(t, cfg, pin, member.Bytes)
				projected, err := w01OrdinaryRoleEvidence(cfg)
				require.NoError(t, err)
				ordinary, err := readConfigs(ctx, log)
				require.True(t, err == nil, "ordinary native loader refused")
				require.NoError(t, overridableConfig.OverrideConfigValues(ordinary.PreferencesConfig.Preferences.OverridableConfigTomlValues, ordinary))
				require.NoError(t, applyFlags(ctx, ordinary, getFlagsConfig(ctx, log), log))
				ordinaryProjection, err := w01OrdinaryRoleEvidence(ordinary)
				require.NoError(t, err)
				require.Equal(t, ordinaryProjection, projected)
				require.Equal(t, ordinary.EpochConfig, cfg.EpochConfig)
				require.Equal(t, ordinary.RoundConfig, cfg.RoundConfig)
				after, err := w01PublicConfigInputs(ctx, role, pkg)
				require.NoError(t, err)
				require.Equal(t, before, after)
				require.True(t, w01VerifyPublicMember(overlay, member))
				return nil
			}
			// Parse argv; do not execute it or open the startup record, keys or state.
			require.True(t, app.Run(role.Argv[3:]) == nil, "native role CLI refused")
			require.Equal(t, 1, calls)
		})
	}
	for i := 0; i < 8; i++ {
		require.True(t, seen[fmt.Sprintf("validator%d", i)])
	}
	for i := 0; i < 4; i++ {
		require.True(t, seen[fmt.Sprintf("observer%d", i)])
	}
	require.NoError(t, os.Chdir(cwd))
	after, err := os.ReadFile(manifest)
	require.True(t, err == nil && w01Digest(after) == expected)
	t.Logf("offline public D16 readback: manifest=%s package_node=%s package_tree=%s roles=%d", expected, pkg.Node.Commit, pkg.Node.Tree, len(seen))
}

func qualSP210D16CheckEffectiveE05(t *testing.T, cfg *config.Configs, pin [sha256.Size]byte, size int64) {
	t.Helper()
	paths := cfg.ConfigurationPathsHolder
	// FA-02 is bound to the owning epoch loader, not a second declaration
	// in the role main envelope, overlay or preference override file.
	for _, path := range []string{paths.MainConfig, paths.DRWA, paths.Preferences} {
		raw, err := os.ReadFile(path)
		require.True(t, err == nil, "sealed public configuration unavailable")
		require.False(t, bytes.Contains(raw, []byte("OutputRollbackOnDestContextEnableEpoch")), "competing rollback binding")
	}
	// Same route/processor selection and pinned-overlay constructor as nodeRunner.
	candidate, err := coreFactory.NewDRWAConfigurationCandidateFromPinnedOverlay(cfg, paths.DRWA, pin, size,
		coreFactory.DRWAConfigurationSupport{ProcessorV1: false, RelayedV3: true})
	require.NoError(t, err)
	require.Equal(t, uint32(2), candidate.EnforcementEpoch())
	epochs, rounds := candidate.ActivationInventory()
	h, err := enablers.NewEnableEpochsHandler(cfg.EpochConfig.EnableEpochs, forking.NewGenericEpochNotifier())
	require.NoError(t, err)
	r, err := enablers.NewEnableRoundsHandler(*cfg.RoundConfig, forking.NewGenericRoundNotifier())
	require.NoError(t, err)
	m, err := statusHandler.NewStatusMetrics(h, r)
	require.NoError(t, err)
	require.Equal(t, h.GetAllEnableEpochs(), epochs)
	require.Equal(t, r.GetAllEnableRounds(), rounds)
	observed := candidate.QualificationEffectiveActivation(h, r)
	require.NotNil(t, observed)
	require.Equal(t, uint32(2), observed.EnforcementEpoch)
	require.Equal(t, uint32(2), observed.SupernovaEpoch)
	require.Equal(t, uint64(40), observed.SupernovaRound)
	require.True(t, observed.RelayedV3Selected)
	require.False(t, observed.ProcessorV1Supported)
	require.Equal(t, uint32(1), observed.SCProcessorV2Epoch)
	require.True(t, observed.SCProcessorV2AtEnforcement)
	require.True(t, observed.JointPredicateAtCoordinate)
	require.True(t, observed.ConsumerAcceptsCoordinate)
	relay := []struct {
		field string
		flag  nativeCore.EnableEpochFlag
	}{
		{"RelayedTransactionsV3EnableEpoch", common.RelayedTransactionsV3Flag},
		{"RelayedTransactionsV3FixESDTTransferEnableEpoch", common.RelayedTransactionsV3FixESDTTransferFlag},
		{"FixRelayedBaseCostEnableEpoch", common.FixRelayedBaseCostFlag},
		{"FixRelayedMoveBalanceToNonPayableSCEnableEpoch", common.FixRelayedMoveBalanceToNonPayableSCFlag},
	}
	require.Len(t, observed.RelayFlags, len(relay))
	for i, tc := range relay {
		require.Equal(t, tc.field, observed.RelayFlags[i].ConfigField)
		require.Equal(t, string(tc.flag), observed.RelayFlags[i].Name)
		require.Equal(t, uint32(1), observed.RelayFlags[i].ActivationEpoch)
		require.True(t, observed.RelayFlags[i].EnabledAtEnforcement)
	}
	// Read the sealed field independently: a missing entry must not masquerade
	// as native epoch zero. Check effective values after the real overrides.
	tree, err := toml.LoadFile(paths.Epoch)
	require.NoError(t, err)
	for _, tc := range []struct {
		field    string
		flag     nativeCore.EnableEpochFlag
		at       uint32
		negative bool
	}{
		{"SupernovaEnableEpoch", common.SupernovaFlag, 2, false},
		{"AndromedaEnableEpoch", common.AndromedaFlag, 1, false},
		{"DynamicESDTEnableEpoch", common.DynamicESDTFlag, 1, false},
		{"ESDTEnableEpoch", common.ESDTFlag, 1, false},
		{"MetaESDTSetEnableEpoch", common.MetaESDTSetFlag, 1, false},
		{"GlobalMintBurnDisableEpoch", common.GlobalMintBurnFlag, 1, true},
		{"NFTStopCreateEnableEpoch", common.NFTStopCreateFlag, 1, false},
		{"SetGuardianEnableEpoch", common.SetGuardianFlag, 1, false},
		{"EGLDInMultiTransferEnableEpoch", common.EGLDInESDTMultiTransferFlag, 1, false},
		{"ESDTMetadataContinuousCleanupEnableEpoch", common.ESDTMetadataContinuousCleanupFlag, 1, false},
		{"SCProcessorV2EnableEpoch", common.SCProcessorV2Flag, 1, false},
		{"RelayedTransactionsV3EnableEpoch", common.RelayedTransactionsV3Flag, 1, false},
		{"RelayedTransactionsV3FixESDTTransferEnableEpoch", common.RelayedTransactionsV3FixESDTTransferFlag, 1, false},
		{"FixRelayedBaseCostEnableEpoch", common.FixRelayedBaseCostFlag, 1, false},
		{"FixRelayedMoveBalanceToNonPayableSCEnableEpoch", common.FixRelayedMoveBalanceToNonPayableSCFlag, 1, false},
		{"ManagedCryptoAPIsEnableEpoch", common.ManagedCryptoAPIsFlag, 1, false},
		{"ESDTMultiTransferEnableEpoch", common.ESDTNFTImprovementV1Flag, 1, false},
		{"BuiltInFunctionsEnableEpoch", common.BuiltInFunctionsFlag, 0, false},
		{"FixDataTrieLeafValidationEnableEpoch", common.FixDataTrieLeafValidationFlag, 1, false},
		{"FixCorrectSmallIntAndGasLimitsEnableEpoch", common.FixCorrectSmallIntAndGasLimitsFlag, 2, false},
		{"OutputRollbackOnDestContextEnableEpoch", common.OutputRollbackOnDestContextFlag, 2, false},
		{"KeepReturnDataOnAsyncTransferCallbackEnableEpoch", common.KeepReturnDataOnAsyncTransferCallbackFlag, 2, false},
		{"KeepExecOrderOnCreatedSCRsEnableEpoch", common.KeepExecOrderOnCreatedSCRsFlag, 1, false},
		{"OptimizeNFTStoreEnableEpoch", common.OptimizeNFTStoreFlag, 1, false},
	} {
		require.Equal(t, int64(tc.at), tree.Get("EnableEpochs."+tc.field), tc.field)
		require.True(t, h.IsFlagDefined(tc.flag), tc.field)
		require.Equal(t, tc.at, h.GetActivationEpoch(tc.flag), tc.field)
		value, exists := epochs[tc.field]
		require.True(t, exists, tc.field)
		require.Equal(t, tc.at, value, tc.field)
		value, exists = m.EnableEpochsMetricsV2()[tc.field]
		require.True(t, exists, tc.field)
		require.Equal(t, tc.at, value, tc.field)
		for _, epoch := range []uint32{0, 1, 2, 3, ^uint32(0)} {
			want := (epoch >= tc.at) != tc.negative
			h.EpochConfirmed(0, 0)
			require.Equal(t, want, h.IsFlagEnabledInEpoch(tc.flag, epoch), tc.field)
			h.EpochConfirmed(epoch, 0)
			require.Equal(t, want, h.IsFlagEnabled(tc.flag), tc.field)
		}
	}
	require.Equal(t, uint64(40), r.GetActivationRound(common.SupernovaRoundFlag))
	require.Equal(t, uint64(40), rounds[string(common.SupernovaRoundFlag)])
	require.Equal(t, rounds, m.EnableRoundsMetrics())
	for _, point := range []struct {
		epoch   uint32
		round   uint64
		enabled bool
	}{
		{1, 39, false}, {1, 40, false}, {2, 39, false}, {2, 40, true}, {3, 41, true},
	} {
		require.Equal(t, point.enabled, common.IsAsyncExecutionEnabledForEpochAndRound(h, r, point.epoch, point.round))
		require.Equal(t, point.enabled, candidate.Enabled(point.epoch, point.round))
		if point.enabled {
			require.NoError(t, candidate.CheckEnforcedBlock(point.epoch, point.round))
		} else {
			require.Error(t, candidate.CheckEnforcedBlock(point.epoch, point.round))
		}
	}
}
