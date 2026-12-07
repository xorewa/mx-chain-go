package core

import (
	"testing"

	nativeCore "github.com/multiversx/mx-chain-core-go/core"
	"github.com/multiversx/mx-chain-go/common"
	"github.com/multiversx/mx-chain-go/common/enablers"
	"github.com/multiversx/mx-chain-go/common/forking"
	"github.com/stretchr/testify/require"
)

type incompleteOrdinaryEpochReport struct {
	common.EnableEpochsHandler
}

func (h *incompleteOrdinaryEpochReport) IsFlagDefined(flag nativeCore.EnableEpochFlag) bool {
	if flag == common.RelayedTransactionsV3Flag {
		return false // detached owner's report does not supply this field yet
	}
	return h.EnableEpochsHandler.IsFlagDefined(flag)
}

func TestQualD16OrdinaryEffectiveActivationAvailability(t *testing.T) {
	cfgs, paths, overlay := qualDRWAEffectiveConfigs(t)
	candidate, err := LoadDRWAConfigurationCandidate(paths, overlay, DRWAConfigurationSupport{RelayedV3: true})
	require.NoError(t, err)
	epochs, err := enablers.NewEnableEpochsHandler(cfgs.EpochConfig.EnableEpochs, forking.NewGenericEpochNotifier())
	require.NoError(t, err)
	rounds, err := enablers.NewEnableRoundsHandler(*cfgs.RoundConfig, forking.NewGenericRoundNotifier())
	require.NoError(t, err)
	expected := candidate.QualificationEffectiveActivation(epochs, rounds)
	require.NotNil(t, expected)

	var pending *DRWAConfigurationCandidate
	require.Nil(t, pending.QualificationEffectiveActivation(epochs, rounds))
	require.Nil(t, candidate.QualificationEffectiveActivation(nil, rounds))
	require.Nil(t, candidate.QualificationEffectiveActivation(epochs, nil))

	// A different ordinarily loaded schedule is not this candidate's
	// selected schedule. No execution or activation is attempted here.
	otherCfg := cfgs.EpochConfig.EnableEpochs
	otherCfg.SupernovaEnableEpoch++
	other, err := enablers.NewEnableEpochsHandler(otherCfg, forking.NewGenericEpochNotifier())
	require.NoError(t, err)
	require.Nil(t, candidate.QualificationEffectiveActivation(other, rounds))
	require.Nil(t, candidate.QualificationEffectiveActivation(&incompleteOrdinaryEpochReport{EnableEpochsHandler: epochs}, rounds))
	require.Equal(t, expected, candidate.QualificationEffectiveActivation(epochs, rounds))
}
