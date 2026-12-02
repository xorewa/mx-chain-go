//go:build drwa_sp219_package

package core

import (
	"crypto/sha256"
	"fmt"
	"os"
	"path/filepath"
	"reflect"
	"testing"

	nativeCore "github.com/multiversx/mx-chain-core-go/core"
	"github.com/multiversx/mx-chain-go/common"
	"github.com/multiversx/mx-chain-go/config"
	"github.com/stretchr/testify/require"
)

// The original role files contain private local filesystem paths; they are
// retained outside Git. Explicit qualification must supply the exact bytes.
// These five package candidates share E05 inputs but have distinct identities.
// This is native configuration readback, not runtime or delivery admission.
func TestQualF2SP219Round18PackageE05(t *testing.T) {
	dir := os.Getenv("DRWA_SP219_PACKAGE_DIR")
	require.NotEmpty(t, dir, "retained round-18 package files required")
	shared := map[string]string{
		"enableEpochs.toml": "9795aac7dd4054ac6e088c0fe4895e2e4d6b0ceeb70050804d15ec5afa2a20e1",
		"enableRounds.toml": "fe4a894b68a5101886448565b6c4aa75c657516a2cabfe9a74da0f09a26b5978",
		"economics.toml":    "72fff420a14fa79f4af49a0bdf177198e869ed6dc1f31decb88c9ab24b5fc64e",
		"ratings.toml":      "b79d017e8447856f097d7e17adb3ec52e8bdcbc8b34ec75bac91baf4e99bbaf4",
		"drwa.toml":         "6f5a31ebaf92b3efe4cf2dac4d88f62d219a49cde7c15f8f09e579f4bd9d3753",
	}
	mainHashes := map[string]string{
		"f318a": "c5c06c8d7198f5a4c2c4d0424486a20162afdba6315a31e86317249f33e17c8a",
		"f318b": "3c0d1421045332efce29e675be2a7f7cf8cff99dda26226d6f52ebe054ee0705",
		"f318c": "124e2c526ddc53a19593a8286b1efa7fdbdb3a7980b47463adb91ac7f19f2852",
		"f318d": "b6e88204c2ce6b6b2d3822e234fab8d66f2f861a00a0fe03cdab6aa576d080f3",
		"f318e": "11f5d91554ec330a30e1bb4c350d5b0cc40c936a930cdffa18efc8e15a46d84e",
	}
	want := map[string]uint32{
		"SupernovaEnableEpoch": 2, "DynamicESDTEnableEpoch": 1, "ESDTEnableEpoch": 1,
		"MetaESDTSetEnableEpoch": 1, "GlobalMintBurnDisableEpoch": 1, "NFTStopCreateEnableEpoch": 1,
		"SetGuardianEnableEpoch": 1, "EGLDInMultiTransferEnableEpoch": 1,
		"ESDTMetadataContinuousCleanupEnableEpoch": 1, "SCProcessorV2EnableEpoch": 1,
		"RelayedTransactionsV3EnableEpoch": 1, "RelayedTransactionsV3FixESDTTransferEnableEpoch": 1,
		"FixRelayedBaseCostEnableEpoch": 1, "FixRelayedMoveBalanceToNonPayableSCEnableEpoch": 1,
		"ManagedCryptoAPIsEnableEpoch": 1, "ESDTMultiTransferEnableEpoch": 1,
		"BuiltInFunctionsEnableEpoch": 0, "FixDataTrieLeafValidationEnableEpoch": 1,
		"FixCorrectSmallIntAndGasLimitsEnableEpoch": 2, "OutputRollbackOnDestContextEnableEpoch": 2,
		"KeepReturnDataOnAsyncTransferCallbackEnableEpoch": 2, "KeepExecOrderOnCreatedSCRsEnableEpoch": 1,
		"OptimizeNFTStoreEnableEpoch": 1,
	}
	positive := map[string]nativeCore.EnableEpochFlag{
		"SupernovaEnableEpoch": common.SupernovaFlag, "DynamicESDTEnableEpoch": common.DynamicESDTFlag,
		"ESDTEnableEpoch": common.ESDTFlag, "MetaESDTSetEnableEpoch": common.MetaESDTSetFlag,
		"NFTStopCreateEnableEpoch": common.NFTStopCreateFlag, "SetGuardianEnableEpoch": common.SetGuardianFlag,
		"EGLDInMultiTransferEnableEpoch":                  common.EGLDInESDTMultiTransferFlag,
		"ESDTMetadataContinuousCleanupEnableEpoch":        common.ESDTMetadataContinuousCleanupFlag,
		"SCProcessorV2EnableEpoch":                        common.SCProcessorV2Flag,
		"RelayedTransactionsV3EnableEpoch":                common.RelayedTransactionsV3Flag,
		"RelayedTransactionsV3FixESDTTransferEnableEpoch": common.RelayedTransactionsV3FixESDTTransferFlag,
		"FixRelayedBaseCostEnableEpoch":                   common.FixRelayedBaseCostFlag,
		"FixRelayedMoveBalanceToNonPayableSCEnableEpoch":  common.FixRelayedMoveBalanceToNonPayableSCFlag,
		"ManagedCryptoAPIsEnableEpoch":                    common.ManagedCryptoAPIsFlag, "ESDTMultiTransferEnableEpoch": common.ESDTNFTImprovementV1Flag,
		"BuiltInFunctionsEnableEpoch": common.BuiltInFunctionsFlag, "FixDataTrieLeafValidationEnableEpoch": common.FixDataTrieLeafValidationFlag,
		"FixCorrectSmallIntAndGasLimitsEnableEpoch":        common.FixCorrectSmallIntAndGasLimitsFlag,
		"OutputRollbackOnDestContextEnableEpoch":           common.OutputRollbackOnDestContextFlag,
		"KeepReturnDataOnAsyncTransferCallbackEnableEpoch": common.KeepReturnDataOnAsyncTransferCallbackFlag,
		"KeepExecOrderOnCreatedSCRsEnableEpoch":            common.KeepExecOrderOnCreatedSCRsFlag,
		"OptimizeNFTStoreEnableEpoch":                      common.OptimizeNFTStoreFlag,
	}
	fixture, fixturePaths, fixtureOverlay := qualDRWAEffectiveConfigs(t)
	public, err := LoadDRWAConfigurationCandidate(fixturePaths, fixtureOverlay, DRWAConfigurationSupport{RelayedV3: true, RegisterMetaESDTPath: true})
	require.NoError(t, err)
	_, publicRounds := public.ActivationInventory()
	fixtureEpochs := reflect.ValueOf(fixture.EpochConfig.EnableEpochs)
	for _, name := range []string{"f318a", "f318b", "f318c", "f318d", "f318e"} {
		t.Run(name, func(t *testing.T) {
			// Bind all inputs before any loader reads them.
			bound := t.TempDir()
			bind := func(file, expected string) {
				t.Helper()
				raw, err := os.ReadFile(filepath.Join(dir, name, file))
				require.NoError(t, err)
				require.Equal(t, expected, fmt.Sprintf("%x", sha256.Sum256(raw)), file)
				require.NoError(t, os.WriteFile(filepath.Join(bound, file), raw, 0600))
			}
			for file, hash := range shared {
				bind(file, hash)
			}
			for _, role := range []string{"validator", "observer"} {
				file := "config_" + role + ".toml"
				bind(file, mainHashes[name])
				t.Run(role, func(t *testing.T) {
					paths := config.ConfigurationPathsHolder{
						MainConfig: filepath.Join(bound, file), Epoch: filepath.Join(bound, "enableEpochs.toml"),
						RoundActivation: filepath.Join(bound, "enableRounds.toml"), Economics: filepath.Join(bound, "economics.toml"),
						Ratings: filepath.Join(bound, "ratings.toml"),
					}
					candidate, err := LoadDRWAConfigurationCandidate(paths, filepath.Join(bound, "drwa.toml"),
						DRWAConfigurationSupport{RelayedV3: true, RegisterMetaESDTPath: true})
					require.NoError(t, err)
					require.Equal(t, uint32(2), candidate.EnforcementEpoch())
					epochs, rounds := candidate.ActivationInventory()
					typed, err := common.LoadEpochConfig(paths.Epoch)
					require.NoError(t, err)
					for field, expected := range want {
						value := reflect.ValueOf(typed.EnableEpochs).FieldByName(field)
						require.True(t, value.IsValid(), field)
						require.Equal(t, reflect.Uint32, value.Kind(), field)
						require.Equal(t, expected, uint32(value.Uint()), field)
						got, ok := epochs[field]
						require.True(t, ok, field)
						require.Equal(t, expected, got, field)
						if prior := uint32(fixtureEpochs.FieldByName(field).Uint()); prior != expected {
							t.Logf("%s public=%d package=%d", field, prior, expected)
						}
					}
					for field, flag := range positive {
						at := want[field]
						require.True(t, candidate.epochs.IsFlagDefined(flag))
						require.Equal(t, at, candidate.epochs.GetActivationEpoch(flag), field)
						require.True(t, candidate.epochs.IsFlagEnabledInEpoch(flag, at), field)
						if at > 0 {
							require.False(t, candidate.epochs.IsFlagEnabledInEpoch(flag, at-1), field)
						}
					}
					require.True(t, candidate.epochs.IsFlagEnabledInEpoch(common.GlobalMintBurnFlag, 0))
					require.False(t, candidate.epochs.IsFlagEnabledInEpoch(common.GlobalMintBurnFlag, 1))
					require.Equal(t, uint64(40), rounds[string(common.SupernovaRoundFlag)])
					t.Logf("SupernovaEnableRound public=%d package=40; enforcement epoch public=%d package=2", publicRounds[string(common.SupernovaRoundFlag)], public.EnforcementEpoch())
					require.Equal(t, want["OptimizeNFTStoreEnableEpoch"], candidate.epochs.GetActivationEpoch(common.SaveToSystemAccountFlag))
					require.Equal(t, want["ESDTMetadataContinuousCleanupEnableEpoch"], candidate.epochs.GetActivationEpoch(common.SendAlwaysFlag))
					require.False(t, candidate.epochs.IsFlagEnabledInEpoch(common.GlobalMintBurnFlag, candidate.EnforcementEpoch()))
					require.True(t, candidate.epochs.IsFlagEnabledInEpoch(common.ESDTFlag, candidate.EnforcementEpoch()))
					require.True(t, candidate.epochs.IsFlagEnabledInEpoch(common.SaveToSystemAccountFlag, 2))
					require.True(t, candidate.epochs.IsFlagEnabledInEpoch(common.SendAlwaysFlag, 2))
					require.False(t, candidate.Enabled(1, 40))
					require.False(t, candidate.Enabled(2, 39))
					require.True(t, candidate.Enabled(2, 40))
					require.NoError(t, candidate.CheckEnforcedBlock(candidate.EnforcementEpoch(), 40))
				})
			}
		})
	}
}
