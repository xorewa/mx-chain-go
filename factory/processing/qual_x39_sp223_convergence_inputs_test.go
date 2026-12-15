package processing

import (
	"testing"

	"github.com/multiversx/mx-chain-core-go/core"
	"github.com/multiversx/mx-chain-go/config"
	factoryMock "github.com/multiversx/mx-chain-go/factory/mock"
	"github.com/multiversx/mx-chain-go/process/drwa"
	"github.com/multiversx/mx-chain-go/testscommon"
	consensusMock "github.com/multiversx/mx-chain-go/testscommon/consensus"
	"github.com/multiversx/mx-chain-go/testscommon/enableEpochsHandlerMock"
	"github.com/multiversx/mx-chain-go/testscommon/processMocks"
	"github.com/stretchr/testify/require"
)

func TestQualX39SP223ConvergenceNativeSourcesAttachOnceBeforeFinality(t *testing.T) {
	var absent *processComponentsFactory
	require.ErrorIs(t, absent.AttachDRWAConvergenceRootWriter(&drwa.RootNativeWriter{}), drwa.ErrNativeConvergenceFamilyUnavailable)
	require.ErrorIs(t, absent.AttachDRWAConvergenceRetirementReader(&drwa.NativeTerminalRetirementReader{}), drwa.ErrNativeConvergenceFamilyUnavailable)
	pcf := &processComponentsFactory{}
	require.ErrorIs(t, pcf.AttachDRWAConvergenceRootWriter(&drwa.RootNativeWriter{}), drwa.ErrNativeConvergenceFamilyUnavailable)
	require.ErrorIs(t, pcf.AttachDRWAConvergenceRetirementReader(&drwa.NativeTerminalRetirementReader{}), drwa.ErrNativeConvergenceFamilyUnavailable)
	require.ErrorIs(t, pcf.AttachDRWAConvergenceRootWriter(nil), drwa.ErrNativeConvergenceFamilyUnavailable)
	require.ErrorIs(t, pcf.AttachDRWAConvergenceRetirementReader(nil), drwa.ErrNativeConvergenceFamilyUnavailable)
	pcf, _ = qualSP222Factory(t)
	pcf.drwaInitialProgrammeStartup = &config.DRWAInitialProgrammeStartup{}
	require.ErrorIs(t, pcf.AttachDRWAConvergenceRootWriter(&drwa.RootNativeWriter{}), drwa.ErrNativeConvergenceFamilyUnavailable)
	pcf.drwaConfigurationCandidate, _, _ = qualS1OverlayCandidate(t, 12)
	root := &drwa.RootNativeWriter{}
	retirement := &drwa.NativeTerminalRetirementReader{}
	require.NoError(t, pcf.AttachDRWAConvergenceRootWriter(root))
	require.NoError(t, pcf.AttachDRWAConvergenceRetirementReader(retirement))
	require.Same(t, root, pcf.drwaConvergenceRootWriter)
	require.Same(t, retirement, pcf.drwaConvergenceRetirementReader)
	require.ErrorIs(t, pcf.AttachDRWAConvergenceRootWriter(root), drwa.ErrNativeConvergenceFamilyUnavailable)
	require.ErrorIs(t, pcf.AttachDRWAConvergenceRetirementReader(retirement), drwa.ErrNativeConvergenceFamilyUnavailable)
	pcf.drwaFinalityImport = &drwa.FinalityImport{}
	pcf.drwaConvergenceRootWriter = nil
	pcf.drwaConvergenceRetirementReader = nil
	require.ErrorIs(t, pcf.AttachDRWAConvergenceRootWriter(root), drwa.ErrNativeConvergenceFamilyUnavailable)
	require.ErrorIs(t, pcf.AttachDRWAConvergenceRetirementReader(retirement), drwa.ErrNativeConvergenceFamilyUnavailable)
}

// SYNTHETIC-TEST: a selected factory refuses to publish any family host when
// the supplied root/retirement reader cannot bind to its native store.
func TestQualX39SP223ConvergenceNativeSourcesRefuseInvalidFactoryBinding(t *testing.T) {
	for _, invalid := range []struct {
		name string
		set  func(*processComponentsFactory)
	}{
		{"unselected root", func(pcf *processComponentsFactory) { pcf.drwaConvergenceRootWriter = &drwa.RootNativeWriter{} }},
		{"missing terminal plan", func(pcf *processComponentsFactory) {
			pcf.drwaConvergenceRetirementReader = &drwa.NativeTerminalRetirementReader{}
		}},
	} {
		t.Run(invalid.name, func(t *testing.T) {
			accounts := qualSP238BudgetStub(100, 1<<20, 10)
			pcf, _ := qualSP222Factory(t)
			pcf.bootstrapComponents = &qualSP222Bootstrap{coordinator: &testscommon.ShardsCoordinatorMock{CurrentShard: core.MetachainShardId}}
			pcf.coreData.(*factoryMock.CoreComponentsMock).EnableEpochsHandlerField = enableEpochsHandlerMock.NewEnableEpochsHandlerStub()
			pcf.config.StateTriesConfig.MaxStateTrieLevelInMemory = 5
			pcf.drwaConfigurationCandidate, _, _ = qualS1OverlayCandidate(t, 12)
			pcf.drwaInitialProgrammeStartup = &config.DRWAInitialProgrammeStartup{Limits: config.DRWAInitialProgrammeLimits{
				RecordBytes: 4096, AggregateBytes: 1 << 16, Records: 100, RetainedBytes: 1 << 20, NewRecordsPerEpoch: 10}}
			pcf.drwaHeaderProofVerifier = &consensusMock.HeaderSigVerifierMock{}
			invalid.set(pcf)
			owner, err := pcf.newDRWAFinalityImport(accounts, &processMocks.HeaderValidatorMock{})
			require.Nil(t, owner)
			require.ErrorIs(t, err, drwa.ErrNativeConvergenceFamilyUnavailable)
		})
	}
}
