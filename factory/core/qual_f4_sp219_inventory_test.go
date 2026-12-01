package core

import (
	"reflect"
	"strconv"
	"testing"

	"github.com/multiversx/mx-chain-go/common"
	"github.com/stretchr/testify/require"
)

// Compare retained E05 and W01 transitive fields to the actual loaded typed
// objects. The public qualification fixture is not the selected deployment.
func TestQualF4SP219EffectiveE05Inventory(t *testing.T) {
	cfgs, paths, overlay := qualDRWAEffectiveConfigs(t)
	support := DRWAConfigurationSupport{RelayedV3: true, RegisterMetaESDTPath: true}
	load, err := LoadDRWAConfigurationCandidate(paths, overlay, support)
	require.NoError(t, err)
	effective, err := NewDRWAConfigurationCandidate(cfgs, load.EnforcementEpoch(), support)
	require.NoError(t, err)
	fields := []string{
		"SupernovaEnableEpoch", "DynamicESDTEnableEpoch", "ESDTEnableEpoch", "MetaESDTSetEnableEpoch",
		"GlobalMintBurnDisableEpoch", "NFTStopCreateEnableEpoch", "SetGuardianEnableEpoch", "EGLDInMultiTransferEnableEpoch",
		"ESDTMetadataContinuousCleanupEnableEpoch", "SCProcessorV2EnableEpoch", "RelayedTransactionsV3EnableEpoch",
		"RelayedTransactionsV3FixESDTTransferEnableEpoch", "FixRelayedBaseCostEnableEpoch",
		"FixRelayedMoveBalanceToNonPayableSCEnableEpoch", "ManagedCryptoAPIsEnableEpoch", "ESDTMultiTransferEnableEpoch",
		"BuiltInFunctionsEnableEpoch", "FixDataTrieLeafValidationEnableEpoch", "FixCorrectSmallIntAndGasLimitsEnableEpoch",
		"OutputRollbackOnDestContextEnableEpoch", "KeepReturnDataOnAsyncTransferCallbackEnableEpoch",
		"KeepExecOrderOnCreatedSCRsEnableEpoch", "OptimizeNFTStoreEnableEpoch",
	}
	epochs, rounds := load.ActivationInventory()
	actualEpochs, actualRounds := effective.ActivationInventory()
	require.Equal(t, epochs, actualEpochs)
	require.Equal(t, rounds, actualRounds)
	typed := reflect.ValueOf(cfgs.EpochConfig.EnableEpochs)
	for _, field := range fields {
		t.Run(field, func(t *testing.T) {
			value := typed.FieldByName(field)
			require.True(t, value.IsValid())
			require.Equal(t, reflect.Uint32, value.Kind())
			got, exists := actualEpochs[field]
			require.True(t, exists)
			require.Equal(t, uint32(value.Uint()), got)
		})
	}
	raw, ok := cfgs.RoundConfig.RoundActivations[string(common.SupernovaRoundFlag)]
	require.True(t, ok)
	round, err := strconv.ParseUint(raw.Round, 10, 64)
	require.NoError(t, err)
	require.Equal(t, round, actualRounds[string(common.SupernovaRoundFlag)])
	require.Equal(t, actualEpochs["OptimizeNFTStoreEnableEpoch"], effective.epochs.GetActivationEpoch(common.SaveToSystemAccountFlag))
	require.Equal(t, actualEpochs["ESDTMetadataContinuousCleanupEnableEpoch"], effective.epochs.GetActivationEpoch(common.SendAlwaysFlag))
	require.False(t, effective.epochs.IsFlagEnabledInEpoch(common.GlobalMintBurnFlag, load.EnforcementEpoch()))
	require.True(t, effective.epochs.IsFlagEnabledInEpoch(common.ESDTFlag, load.EnforcementEpoch()))
	require.NoError(t, effective.CheckEnforcedBlock(load.EnforcementEpoch(), round))
}
