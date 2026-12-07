package core

import (
	"testing"

	"github.com/multiversx/mx-chain-go/common/enablers"
	"github.com/multiversx/mx-chain-go/common/forking"
	"github.com/stretchr/testify/require"
)

func TestQualR22EffectiveActivationRequiresActualConfiguration(t *testing.T) {
	cfgs, paths, overlay := qualDRWAEffectiveConfigs(t)
	candidate, err := LoadDRWAConfigurationCandidate(paths, overlay, DRWAConfigurationSupport{RelayedV3: true})
	require.NoError(t, err)
	epochs, err := enablers.NewEnableEpochsHandler(cfgs.EpochConfig.EnableEpochs, forking.NewGenericEpochNotifier())
	require.NoError(t, err)
	rounds, err := enablers.NewEnableRoundsHandler(*cfgs.RoundConfig, forking.NewGenericRoundNotifier())
	require.NoError(t, err)
	require.Nil(t, candidate.QualificationEffectiveActivation(nil, rounds))
	require.Nil(t, candidate.QualificationEffectiveActivation(epochs, nil))
	cfg := cfgs.EpochConfig.EnableEpochs
	cfg.SCProcessorV2EnableEpoch++
	other, err := enablers.NewEnableEpochsHandler(cfg, forking.NewGenericEpochNotifier())
	require.NoError(t, err)
	require.Nil(t, candidate.QualificationEffectiveActivation(other, rounds))
	require.NotNil(t, candidate.QualificationEffectiveActivation(epochs, rounds))
}
