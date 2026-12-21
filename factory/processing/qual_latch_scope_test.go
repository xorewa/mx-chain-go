package processing

import (
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/multiversx/mx-chain-go/config"
	factoryCore "github.com/multiversx/mx-chain-go/factory/core"
)

// LATCH finding 1. A configuration candidate alone does not make a DRWA
// deployment: the metachain classifier (and with it every path to the
// System-VM execution latch) is created only with the initial programme
// startup, the configuration whose presence also installs the epoch
// readiness check (node/nodeRunner.go: installDRWAStartupSets(configs.DRWAInitialProgrammeStartup != nil, ...)).
func TestQualLatchClassifierOnlyWithInitialProgrammeStartup(t *testing.T) {
	pcf := &processComponentsFactory{drwaConfigurationCandidate: &factoryCore.DRWAConfigurationCandidate{}}
	require.False(t, pcf.isDRWADeployment())
	owner, err := pcf.newDRWAMetaClassification()
	require.NoError(t, err)
	require.Nil(t, owner, "no classifier, so the System VM context has no DRWA entry and no latch")
	require.Nil(t, drwaClassifierOf(owner))
	require.Nil(t, drwaTokenClassifierOf(owner))
	classifier, builtIn := pcf.drwaReadOnlyClassifier(nil, nil)
	require.Nil(t, classifier, "the simulator has no DRWA classifier either")
	require.Nil(t, builtIn)

	pcf.drwaInitialProgrammeStartup = &config.DRWAInitialProgrammeStartup{}
	require.True(t, pcf.isDRWADeployment(), "the startup configuration is what makes the deployment")
}
