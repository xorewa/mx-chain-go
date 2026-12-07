package core

import (
	"testing"

	nativeCore "github.com/multiversx/mx-chain-core-go/core"
	"github.com/multiversx/mx-chain-go/common"
	"github.com/multiversx/mx-chain-go/common/enablers"
	"github.com/multiversx/mx-chain-go/common/forking"
	"github.com/stretchr/testify/require"
)

// Ordinary positive readback of the existing public native configuration
// fixture. No block or transaction is executed.
func TestQualD16OrdinaryEffectiveActivationConsumer(t *testing.T) {
	cfgs, paths, overlay := qualDRWAEffectiveConfigs(t)
	candidate, err := LoadDRWAConfigurationCandidate(paths, overlay, DRWAConfigurationSupport{RelayedV3: true})
	require.NoError(t, err)
	epochs, err := enablers.NewEnableEpochsHandler(cfgs.EpochConfig.EnableEpochs, forking.NewGenericEpochNotifier())
	require.NoError(t, err)
	rounds, err := enablers.NewEnableRoundsHandler(*cfgs.RoundConfig, forking.NewGenericRoundNotifier())
	require.NoError(t, err)
	observed := candidate.QualificationEffectiveActivation(epochs, rounds)
	require.NotNil(t, observed)
	require.Equal(t, candidate.EnforcementEpoch(), observed.EnforcementEpoch)
	require.Equal(t, epochs.GetActivationEpoch(common.SupernovaFlag), observed.SupernovaEpoch)
	require.Equal(t, rounds.GetActivationRound(common.SupernovaRoundFlag), observed.SupernovaRound)
	require.True(t, observed.RelayedV3Selected)
	require.True(t, observed.JointPredicateAtCoordinate)
	require.True(t, observed.ConsumerAcceptsCoordinate)
	require.Equal(t, epochs.GetActivationEpoch(common.SCProcessorV2Flag), observed.SCProcessorV2Epoch)
	require.Equal(t, epochs.IsFlagEnabledInEpoch(common.SCProcessorV2Flag, observed.EnforcementEpoch), observed.SCProcessorV2AtEnforcement)
	flags := []nativeCore.EnableEpochFlag{common.RelayedTransactionsV3Flag, common.RelayedTransactionsV3FixESDTTransferFlag,
		common.FixRelayedBaseCostFlag, common.FixRelayedMoveBalanceToNonPayableSCFlag}
	require.Len(t, observed.RelayFlags, len(flags))
	for i, flag := range flags {
		require.Equal(t, string(flag), observed.RelayFlags[i].Name)
		require.Equal(t, epochs.GetActivationEpoch(flag), observed.RelayFlags[i].ActivationEpoch)
		require.Equal(t, epochs.GetAllEnableEpochs()[observed.RelayFlags[i].ConfigField], observed.RelayFlags[i].ActivationEpoch)
		require.True(t, observed.RelayFlags[i].EnabledAtEnforcement)
	}
}
