package core

import (
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	nativeCore "github.com/multiversx/mx-chain-core-go/core"
	"github.com/multiversx/mx-chain-go/common"
	"github.com/multiversx/mx-chain-go/common/enablers"
	"github.com/multiversx/mx-chain-go/common/forking"
	"github.com/multiversx/mx-chain-go/config"
	"github.com/multiversx/mx-chain-go/config/overridableConfig"
	"github.com/stretchr/testify/require"
)

// E05/W01 and owner 51: repeat the actual native preferences/load/admission
// sequence on independent copies of the current shipped native files, with a pinned
// synthetic enforcement overlay. Record the
// whole effective epoch/round inventory and all 23 E05 predicates for valid
// stock and compatible preference profiles. This is not a deployed role,
// recovered node, generated-package or first-use execution test.
func TestQualSP219Z7PreferencesReloadPublicConfiguration(t *testing.T) {
	fields := []struct {
		name     string
		flag     nativeCore.EnableEpochFlag
		stock    uint32
		moved    uint32
		negative bool
	}{
		{"SupernovaEnableEpoch", common.SupernovaFlag, 2, 2, false},
		{"DynamicESDTEnableEpoch", common.DynamicESDTFlag, 1, 2, false},
		{"ESDTEnableEpoch", common.ESDTFlag, 1, 3, false},
		{"MetaESDTSetEnableEpoch", common.MetaESDTSetFlag, 1, 3, false},
		{"GlobalMintBurnDisableEpoch", common.GlobalMintBurnFlag, 1, 3, true},
		{"NFTStopCreateEnableEpoch", common.NFTStopCreateFlag, 1, 3, false},
		{"SetGuardianEnableEpoch", common.SetGuardianFlag, 1, 3, false},
		{"EGLDInMultiTransferEnableEpoch", common.EGLDInESDTMultiTransferFlag, 1, 3, false},
		{"ESDTMetadataContinuousCleanupEnableEpoch", common.ESDTMetadataContinuousCleanupFlag, 1, 3, false},
		{"SCProcessorV2EnableEpoch", common.SCProcessorV2Flag, 1, 3, false},
		{"RelayedTransactionsV3EnableEpoch", common.RelayedTransactionsV3Flag, 1, 3, false},
		{"RelayedTransactionsV3FixESDTTransferEnableEpoch", common.RelayedTransactionsV3FixESDTTransferFlag, 1, 3, false},
		{"FixRelayedBaseCostEnableEpoch", common.FixRelayedBaseCostFlag, 1, 3, false},
		{"FixRelayedMoveBalanceToNonPayableSCEnableEpoch", common.FixRelayedMoveBalanceToNonPayableSCFlag, 1, 3, false},
		{"ManagedCryptoAPIsEnableEpoch", common.ManagedCryptoAPIsFlag, 1, 3, false},
		{"ESDTMultiTransferEnableEpoch", common.ESDTNFTImprovementV1Flag, 1, 3, false},
		{"BuiltInFunctionsEnableEpoch", common.BuiltInFunctionsFlag, 0, 3, false},
		{"FixDataTrieLeafValidationEnableEpoch", common.FixDataTrieLeafValidationFlag, 1, 6, false},
		{"FixCorrectSmallIntAndGasLimitsEnableEpoch", common.FixCorrectSmallIntAndGasLimitsFlag, 2, 7, false},
		{"OutputRollbackOnDestContextEnableEpoch", common.OutputRollbackOnDestContextFlag, 2, 8, false},
		{"KeepReturnDataOnAsyncTransferCallbackEnableEpoch", common.KeepReturnDataOnAsyncTransferCallbackFlag, 2, 9, false},
		{"KeepExecOrderOnCreatedSCRsEnableEpoch", common.KeepExecOrderOnCreatedSCRsFlag, 1, 3, false},
	}
	for _, profile := range []string{"stock", "compatible_preferences"} {
		t.Run(profile, func(t *testing.T) {
			var firstEpochs map[string]uint32
			var firstRounds map[string]uint64
			for attempt := 0; attempt < 2; attempt++ {
				t.Run(fmt.Sprintf("independent_load_%d", attempt+1), func(t *testing.T) {
					paths, overlay := qualDRWALoadedFiles(t)
					cfgs := &config.Configs{}
					var err error
					cfgs.GeneralConfig, err = common.LoadMainConfig(paths.MainConfig)
					require.NoError(t, err)
					cfgs.EpochConfig, err = common.LoadEpochConfig(paths.Epoch)
					require.NoError(t, err)
					cfgs.RoundConfig, err = common.LoadRoundConfig(paths.RoundActivation)
					require.NoError(t, err)
					cfgs.EconomicsConfig, err = common.LoadEconomicsConfig(paths.Economics)
					require.NoError(t, err)
					cfgs.RatingsConfig, err = common.LoadRatingsConfig(paths.Ratings)
					require.NoError(t, err)
					beforeEpochFile, err := os.ReadFile(paths.Epoch)
					require.NoError(t, err)
					beforeRoundFile, err := os.ReadFile(paths.RoundActivation)
					require.NoError(t, err)
					items := make([]string, 0, len(fields))
					if profile == "compatible_preferences" {
						for _, f := range fields {
							if f.stock != f.moved {
								items = append(items, fmt.Sprintf("{ File = 'enableEpochs.toml', Path = 'EnableEpochs.%s', Value = %d }", f.name, f.moved))
							}
						}
					}
					prefsPath := filepath.Join(t.TempDir(), "preferences.toml")
					// Use the shipped no-override representation: the array is
					// absent, not an explicit empty TOML array.
					shippedPrefs, err := os.ReadFile("../../cmd/node/config/prefs.toml")
					require.NoError(t, err)
					prefsBody := string(shippedPrefs)
					if len(items) != 0 {
						const section = "[Preferences]\n"
						require.Equal(t, 1, strings.Count(prefsBody, section))
						prefsBody = strings.Replace(prefsBody, section, section+"OverridableConfigTomlValues = ["+strings.Join(items, ", ")+"]\n", 1)
					}
					require.NoError(t, os.WriteFile(prefsPath, []byte(prefsBody), 0600))
					prefs, err := common.LoadPreferencesConfig(prefsPath)
					require.NoError(t, err)
					require.Len(t, prefs.Preferences.OverridableConfigTomlValues, len(items))
					require.NoError(t, overridableConfig.OverrideConfigValues(prefs.Preferences.OverridableConfigTomlValues, cfgs))
					before, err := json.Marshal(cfgs)
					require.NoError(t, err)
					native, err := enablers.NewEnableEpochsHandler(cfgs.EpochConfig.EnableEpochs, forking.NewGenericEpochNotifier())
					require.NoError(t, err)
					nativeRounds, err := enablers.NewEnableRoundsHandler(*cfgs.RoundConfig, forking.NewGenericRoundNotifier())
					require.NoError(t, err)
					overlayBytes, err := os.ReadFile(overlay)
					require.NoError(t, err)
					pin := sha256.Sum256(overlayBytes)
					candidate, err := NewDRWAConfigurationCandidateFromPinnedOverlay(cfgs, overlay, pin, int64(len(overlayBytes))+1, DRWAConfigurationSupport{RelayedV3: true, RegisterMetaESDTPath: true})
					require.NoError(t, err)
					require.True(t, candidate.MatchesPinnedOverlay(overlay, pin))
					require.Equal(t, uint32(3), candidate.EnforcementEpoch())
					epochs, rounds := candidate.ActivationInventory()
					require.Equal(t, native.GetAllEnableEpochs(), epochs)
					require.Equal(t, nativeRounds.GetAllEnableRounds(), rounds)
					require.Equal(t, uint64(440), rounds["SupernovaEnableRound"])
					for _, f := range fields {
						want := f.stock
						if profile == "compatible_preferences" {
							want = f.moved
						}
						require.Equal(t, want, epochs[f.name], f.name)
						for _, epoch := range []uint32{0, 1, 2, 3, 4, 5, 6, 7, 8, 9, ^uint32(0)} {
							enabled := epoch >= want
							if f.negative {
								enabled = epoch < want
							}
							require.Equal(t, enabled, native.IsFlagEnabledInEpoch(f.flag, epoch), f.name)
							require.Equal(t, enabled, candidate.epochs.IsFlagEnabledInEpoch(f.flag, epoch), f.name)
						}
					}
					for _, epoch := range []uint32{3, 4, 6, 7, 8, 9, ^uint32(0)} {
						require.True(t, common.IsAsyncExecutionEnabledForEpochAndRound(native, nativeRounds, epoch, 440))
						require.NoError(t, candidate.CheckEnforcedBlock(epoch, 440))
					}
					if attempt == 0 {
						firstEpochs, firstRounds = epochs, rounds
					} else {
						require.Equal(t, firstEpochs, epochs)
						require.Equal(t, firstRounds, rounds)
					}
					after, err := json.Marshal(cfgs)
					require.NoError(t, err)
					require.Equal(t, before, after)
					afterEpochFile, err := os.ReadFile(paths.Epoch)
					require.NoError(t, err)
					afterRoundFile, err := os.ReadFile(paths.RoundActivation)
					require.NoError(t, err)
					require.Equal(t, beforeEpochFile, afterEpochFile)
					require.Equal(t, beforeRoundFile, afterRoundFile)
				})
			}
		})
	}
}
