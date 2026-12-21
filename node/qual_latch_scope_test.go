package node

import (
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/multiversx/mx-chain-go/config"
)

// LATCH finding 1. Without the initial programme startup configuration the
// node has no DRWA configuration candidate (so no DRWA deployment, classifier
// or System-VM latch); with it, the startup readiness check is mandatory and
// a startup that carries inputs without it is refused.
func TestQualLatchDeploymentAndReadinessShareTheStartupConfiguration(t *testing.T) {
	configs := &config.Configs{GeneralConfig: &config.Config{}}
	programmes, startup, candidate, err := loadManagedInitialProgrammeData(configs, nil)
	require.NoError(t, err)
	require.Nil(t, programmes)
	require.Nil(t, startup)
	require.Nil(t, candidate, "no candidate, no DRWA deployment")
	require.NoError(t, installDRWAStartupSets(configs.DRWAInitialProgrammeStartup != nil, nil, nil), "nothing to check")

	configs.GeneralConfig.GeneralSettings.DRWAInitialProgrammeInputs = []config.DRWAInitialProgrammeInput{{}}
	_, _, candidate, err = loadManagedInitialProgrammeData(configs, nil)
	require.Error(t, err, "programme inputs without the startup configuration are refused, never a partial deployment")
	require.Nil(t, candidate)
}
