package processing

import (
	"testing"

	"github.com/multiversx/mx-chain-core-go/core"
	"github.com/multiversx/mx-chain-go/config"
	factoryMock "github.com/multiversx/mx-chain-go/factory/mock"
	"github.com/multiversx/mx-chain-go/process"
	"github.com/multiversx/mx-chain-go/process/drwa"
	"github.com/multiversx/mx-chain-go/testscommon"
	consensusMock "github.com/multiversx/mx-chain-go/testscommon/consensus"
	"github.com/multiversx/mx-chain-go/testscommon/enableEpochsHandlerMock"
	"github.com/multiversx/mx-chain-go/testscommon/processMocks"
	"github.com/stretchr/testify/require"
)

// SP2-23: the production convergence host is built on the metachain node of a
// DRWA deployment only, from the deployment's own limits. An installed slot
// still refuses without its authoritative native producer. A shard node gets
// the bare import owner as before.
func TestQualSP223ConvergenceHostExistsOnlyOnTheMetachainOfADRWADeployment(t *testing.T) {
	// The state of a node at its owners' construction holds the budget
	// limits its genesis committed (SP2-29 item 7 A): the same three this
	// test starts its nodes with.
	accounts := qualSP238BudgetStub(100, 1<<20, 10)
	validator := &processMocks.HeaderValidatorMock{}
	limits := config.DRWAInitialProgrammeLimits{RecordBytes: 4096, AggregateBytes: 1 << 16,
		Records: 100, RetainedBytes: 1 << 20, NewRecordsPerEpoch: 10}

	shard, _ := qualSP222Factory(t)
	shard.drwaConfigurationCandidate, _, _ = qualS1OverlayCandidate(t, 12)
	shard.drwaInitialProgrammeStartup = &config.DRWAInitialProgrammeStartup{Limits: limits}
	shard.drwaHeaderProofVerifier = &consensusMock.HeaderSigVerifierMock{}
	owner, err := shard.newDRWAFinalityImport(accounts, validator)
	require.NoError(t, err)
	_, isMeta := owner.(*drwaMetaFinalityImport)
	require.False(t, isMeta, "an execution shard has no convergence host")

	meta, _ := qualSP222Factory(t)
	meta.bootstrapComponents = &qualSP222Bootstrap{coordinator: &testscommon.ShardsCoordinatorMock{CurrentShard: core.MetachainShardId}}
	meta.coreData.(*factoryMock.CoreComponentsMock).EnableEpochsHandlerField = enableEpochsHandlerMock.NewEnableEpochsHandlerStub()
	meta.config.StateTriesConfig.MaxStateTrieLevelInMemory = 5
	owner, err = meta.newDRWAFinalityImport(accounts, validator)
	require.NoError(t, err)
	require.Nil(t, owner, "an ordinary metachain node gets neither")

	meta.drwaConfigurationCandidate, _, _ = qualS1OverlayCandidate(t, 12)
	meta.drwaInitialProgrammeStartup = &config.DRWAInitialProgrammeStartup{Limits: limits}
	meta.drwaHeaderProofVerifier = &consensusMock.HeaderSigVerifierMock{}
	owner, err = meta.newDRWAFinalityImport(accounts, validator)
	require.NoError(t, err)
	installed, isMeta := owner.(*drwaMetaFinalityImport)
	require.True(t, isMeta)
	var handler process.DRWAFinalityImportHandler = installed
	require.False(t, handler.IsInterfaceNil())
	require.Same(t, meta.drwaFinalityImport, installed.FinalityImport)
	require.NotNil(t, installed.rootHistory, "the metachain factory installs a fail-closed native root history reader")
	_, err = installed.rootHistory.ReadRootSelectedAt(drwa.RootNativeSelectedContext{})
	require.ErrorIs(t, err, drwa.ErrRootAuthenticSourcePending, "no physical allocation can be inferred at startup")
	require.False(t, installed.rootHistory.HasNativeSelectedParent(), "an incomplete synthetic factory has no execution-parent reader")
	require.Nil(t, installed.rootSource)
	require.Nil(t, installed.rootEffectivity)
	host := installed.DRWAConvergenceHost()
	require.NotNil(t, host)
	// A malformed binding is refused even with native family slots installed.
	require.Error(t, host.VerifyTransition([]byte("any binding")))
	for _, family := range []string{drwa.ConvergenceFamilyCEB, drwa.ConvergenceFamilyContinuation,
		drwa.ConvergenceFamilyRecoveryCEB, drwa.ConvergenceFamilyRebindFence,
		drwa.ConvergenceFamilyRoot, drwa.ConvergenceFamilyRetirement} {
		require.True(t, host.HasFamilyOwner(family), family)
	}
	for _, held := range []string{"PLANE_STATE", "RELEASE_READINESS", "EMERGENCY_CROSSING"} {
		require.False(t, host.HasFamilyOwner(held), held)
		require.Error(t, host.SetFamilyOwner(held, installed.DRWALifecycleSealOrigin()), held)
	}

	for name, change := range map[string]func(*config.DRWAInitialProgrammeLimits){
		"no record budget": func(l *config.DRWAInitialProgrammeLimits) { l.Records = 0 },
		"no byte budget":   func(l *config.DRWAInitialProgrammeLimits) { l.RetainedBytes = 0 },
		"no epoch rate":    func(l *config.DRWAInitialProgrammeLimits) { l.NewRecordsPerEpoch = 0 },
		"no evidence":      func(l *config.DRWAInitialProgrammeLimits) { l.AggregateBytes = 0 },
	} {
		changed := limits
		change(&changed)
		meta.drwaInitialProgrammeStartup = &config.DRWAInitialProgrammeStartup{Limits: changed}
		_, err = meta.newDRWAFinalityImport(accounts, validator)
		require.Error(t, err, name+": refused, not defaulted")
	}
	var nilImport *drwaMetaFinalityImport
	require.True(t, nilImport.IsInterfaceNil())
	require.Error(t, host.SetFamilyOwner(drwa.ConvergenceFamilyRoot, nil))
}

// SYNTHETIC — localnet only; does not satisfy any authentic-source requirement (entry 296).
// A factory with the original native parent reader binds the root readers to
// that same finality owner, while the absent physical selection still refuses.
func TestC2JRootNativeFactoryBindsOnlyWithSelectedParent(t *testing.T) {
	node := qualSP225MetaNode(t, true, qualSP225GenesisStore(t, qualSP225Regulated))
	r22ClassifiedMetaConfigure(t, node.pcf, 12)
	owners := qualSP238Owners(t, node)
	require.NotNil(t, owners.rootHistory)
	require.True(t, owners.rootHistory.HasNativeSelectedParent())
	require.NotNil(t, owners.rootSource)
	require.NotNil(t, owners.rootEffectivity)
	_, err := owners.rootSource.ReadSelectedRoot()
	require.Error(t, err, "an unselected physical history key cannot authenticate a root")
	_, err = owners.rootEffectivity.ReadVerifiedRootEffectivity([]byte("SYNTHETIC token"), 1, []byte("SYNTHETIC CEB"))
	require.Error(t, err, "an unselected lineage cannot receive rooted effectivity credit")
}
