package processing

import (
	"testing"

	"github.com/multiversx/mx-chain-core-go/core"
	"github.com/multiversx/mx-chain-go/common"
	"github.com/multiversx/mx-chain-go/config"
	factoryMock "github.com/multiversx/mx-chain-go/factory/mock"
	"github.com/multiversx/mx-chain-go/process/drwa"
	"github.com/multiversx/mx-chain-go/testscommon"
	consensusMock "github.com/multiversx/mx-chain-go/testscommon/consensus"
	"github.com/multiversx/mx-chain-go/testscommon/enableEpochsHandlerMock"
	"github.com/multiversx/mx-chain-go/testscommon/processMocks"
	"github.com/stretchr/testify/require"
)

func TestQualX64R50LifecycleOriginCannotReplaceExistingNativeFamilyOwner(t *testing.T) {
	accounts := qualSP238BudgetStub(100, 1<<20, 10)
	validator := &processMocks.HeaderValidatorMock{}
	pcf, _ := qualSP222Factory(t)
	pcf.bootstrapComponents = &qualSP222Bootstrap{coordinator: &testscommon.ShardsCoordinatorMock{
		CurrentShard: core.MetachainShardId, NoShards: 3}}
	pcf.coreData.(*factoryMock.CoreComponentsMock).EnableEpochsHandlerField = enableEpochsHandlerMock.NewEnableEpochsHandlerStub()
	pcf.config.StateTriesConfig.MaxStateTrieLevelInMemory = 5
	pcf.drwaConfigurationCandidate, _, _ = qualS1OverlayCandidate(t, 12)
	pcf.drwaInitialProgrammeStartup = &config.DRWAInitialProgrammeStartup{Limits: config.DRWAInitialProgrammeLimits{
		RecordBytes: 4096, AggregateBytes: 1 << 16, Records: 100,
		RetainedBytes: 1 << 20, NewRecordsPerEpoch: 10}}
	pcf.drwaHeaderProofVerifier = &consensusMock.HeaderSigVerifierMock{}
	importer, err := pcf.newDRWAFinalityImport(accounts, validator)
	require.NoError(t, err)
	installed := importer.(*drwaMetaFinalityImport)
	budget, err := pcf.drwaBudgetLimits(accounts)
	require.NoError(t, err)
	exclusions, err := common.NewConfiguredRoundExclusionHandler(&pcf.config)
	require.NoError(t, err)
	for _, family := range []string{
		drwa.ConvergenceFamilyCEB, drwa.ConvergenceFamilyContinuation,
		drwa.ConvergenceFamilyRecoveryCEB, drwa.ConvergenceFamilyRebindFence,
		drwa.ConvergenceFamilyRoot, drwa.ConvergenceFamilyRetirement,
	} {
		t.Run(family, func(t *testing.T) {
			host, hostErr := drwa.NewNativeConvergenceHost(drwa.ArgsNativeConvergenceHost{
				Accounts: accounts, Marshaller: pcf.coreData.InternalMarshalizer(), Hasher: pcf.coreData.Hasher(),
				EnableEpochsHandler:  pcf.coreData.EnableEpochsHandler(),
				MaxTrieLevelInMemory: pcf.config.StateTriesConfig.MaxStateTrieLevelInMemory,
				Validator:            validator, Proofs: pcf.drwaHeaderProofVerifier,
				Integrity: pcf.bootstrapComponents.HeaderIntegrityVerifier(), Exclusions: exclusions,
				Block: installed.FinalityImport, Limits: budget,
				RecordBytes:   pcf.drwaInitialProgrammeStartup.Limits.RecordBytes,
				EvidenceBytes: pcf.drwaInitialProgrammeStartup.Limits.AggregateBytes,
				Activation:    pcf.drwaConfigurationCandidate.CheckEnforcedBlock,
			})
			require.NoError(t, hostErr)
			require.NoError(t, host.SetFamilyOwner(family, installed.lifecycleSeal),
				"the test preoccupies one native family before assembly")
			seal, bootstrap, installErr := pcf.installDRWALifecycleSealOrigin(accounts, host, installed.funding)
			require.Error(t, installErr, "an existing family owner cannot be replaced: %s", family)
			require.Nil(t, seal)
			require.Nil(t, bootstrap)
			require.True(t, host.HasFamilyOwner(family))
		})
	}
	// A detached root writer cannot be installed as the authenticated root
	// family, even when every earlier family slot is available.
	host, err := drwa.NewNativeConvergenceHost(drwa.ArgsNativeConvergenceHost{
		Accounts: accounts, Marshaller: pcf.coreData.InternalMarshalizer(), Hasher: pcf.coreData.Hasher(),
		EnableEpochsHandler:  pcf.coreData.EnableEpochsHandler(),
		MaxTrieLevelInMemory: pcf.config.StateTriesConfig.MaxStateTrieLevelInMemory,
		Validator:            validator, Proofs: pcf.drwaHeaderProofVerifier,
		Integrity: pcf.bootstrapComponents.HeaderIntegrityVerifier(), Exclusions: exclusions,
		Block: installed.FinalityImport, Limits: budget,
		RecordBytes:   pcf.drwaInitialProgrammeStartup.Limits.RecordBytes,
		EvidenceBytes: pcf.drwaInitialProgrammeStartup.Limits.AggregateBytes,
		Activation:    pcf.drwaConfigurationCandidate.CheckEnforcedBlock,
	})
	require.NoError(t, err)
	pcf.drwaConvergenceRootWriter = &drwa.RootNativeWriter{}
	seal, bootstrap, err := pcf.installDRWALifecycleSealOrigin(accounts, host, installed.funding)
	require.ErrorIs(t, err, drwa.ErrNativeConvergenceFamilyUnavailable)
	require.Nil(t, seal)
	require.Nil(t, bootstrap)
}
