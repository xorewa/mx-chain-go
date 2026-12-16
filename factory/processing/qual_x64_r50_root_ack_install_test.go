package processing

import (
	"testing"

	"github.com/multiversx/mx-chain-go/config"
	factoryCore "github.com/multiversx/mx-chain-go/factory/core"
	"github.com/multiversx/mx-chain-go/process/drwa"
	"github.com/stretchr/testify/require"
)

func TestQualX64R50RootAckCannotInstallOnOrdinaryFactory(t *testing.T) {
	pcf := &processComponentsFactory{drwaRootPhaseAck: &drwa.RootGasPhaseAckOutcome{}}
	require.ErrorIs(t, pcf.installDRWARootPhaseAck(nil), drwa.ErrRootEffectivity,
		"a detached ACK cannot become an ordinary metachain outcome")
}

func TestQualX64R50DetachedRootAckRefusesDRWAInstallation(t *testing.T) {
	pcf := &processComponentsFactory{
		drwaConfigurationCandidate:  &factoryCore.DRWAConfigurationCandidate{},
		drwaInitialProgrammeStartup: &config.DRWAInitialProgrammeStartup{},
		drwaRootPhaseAck:            &drwa.RootGasPhaseAckOutcome{},
	}
	require.ErrorIs(t, pcf.installDRWARootPhaseAck(&drwa.MetaClassification{}),
		drwa.ErrInvalidRegistryRegistration,
		"a detached callback has no paid gas phase or canonical credit")
}
