package processing

import (
	"crypto/sha256"
	"os"
	"path/filepath"
	"testing"

	factoryCore "github.com/multiversx/mx-chain-go/factory/core"
	"github.com/multiversx/mx-chain-go/process/drwa"
	consensusMock "github.com/multiversx/mx-chain-go/testscommon/consensus"
	"github.com/multiversx/mx-chain-go/testscommon/processMocks"
	"github.com/stretchr/testify/require"
)

func newF2NativeHolderPolicyFactory(t *testing.T) *qualSP222Shard {
	t.Helper()
	node := qualSP238SShardNode(t, true, func(pcf *processComponentsFactory) {
		effective := qualS1EffectiveConfigs(t)
		raw := []byte("DRWAEnforcementEnableEpoch = 12\n[DRWASyntheticLifecycle]\nClassifiedSyntheticQualification = true\nMaxCertificateValidityMilliseconds = 596000\n")
		path := filepath.Join(t.TempDir(), "drwa.toml")
		require.NoError(t, os.WriteFile(path, raw, 0600))
		var err error
		pcf.drwaConfigurationCandidate, err = factoryCore.NewDRWAConfigurationCandidateFromPinnedOverlay(effective, path, sha256.Sum256(raw), int64(len(raw)), factoryCore.DRWAConfigurationSupport{ProcessorV1: true, RelayedV3: true})
		require.NoError(t, err)
	})
	node.pcf.drwaHeaderProofVerifier = &consensusMock.HeaderSigVerifierMock{}
	node.pcf.bootstrapComponents = &qualSP222Bootstrap{coordinator: node.pcf.bootstrapComponents.ShardCoordinator()}
	return node
}
func TestQualF2NativeHolderPolicyFactory(t *testing.T) {
	node := newF2NativeHolderPolicyFactory(t)
	a := node.pcf.drwaHolderDecisionAdmission
	require.NotNil(t, a)
	sealFunction, err := node.builtIns.Get(drwa.LifecycleSealFunctionName)
	require.NoError(t, err)
	seal := drwa.LifecycleSealOf(sealFunction)
	require.NotNil(t, seal)
	require.ErrorIs(t, a.SetRequalification(seal.Dependencies()), drwa.ErrHolderDecisionAdmission, "factory installs the owning local current target reader once")
	require.Nil(t, a.NativeHolderPolicy(), "not published before original importer construction")
	owner, err := node.pcf.newDRWAFinalityImport(node.store, &processMocks.HeaderValidatorMock{})
	require.NoError(t, err)
	require.Same(t, owner, node.pcf.drwaFinalityImport)
	policy := a.NativeHolderPolicy()
	require.NotNil(t, policy)
	require.Same(t, policy, a.NativeHolderPolicy())
	require.ErrorIs(t, a.BindNativeCurrentControl(node.pcf.drwaSetupShard), drwa.ErrHolderDecisionAdmission, "classified factory already binds its actual current-control owner")
	require.ErrorIs(t, a.BindNativeInitialPlane(node.pcf.drwaFinalityImport), drwa.ErrHolderDecisionAdmission, "classified factory already binds INITIAL to its actual original importer")
	require.NoError(t, node.pcf.bindDRWASetupShardTime(node.hook, node.store))
	header := qualSP224Header(0, 12, 440, 1000)
	context, end, err := qualSP224Evaluate(t, node.hook, header)
	require.NoError(t, err)
	defer end()
	identity, _ := context.HeaderIdentity()
	require.NoError(t, owner.BeginBlock(header, identity))
	defer owner.EndBlock(false)
	before, err := node.store.RootHash()
	require.NoError(t, err)
	journal := node.store.JournalLen()
	// The actual installed policy is what a native recipient consumer reads.
	// The existing EOA, correctly installed header and classified deployment
	// alone do not supply the current CEB, canonical holder or authority.
	marked, epoch, eligible, cleared, err := policy.CurrentDestinationHolderFactors([]byte(qualSP222Fresh), node.sender, 1)
	require.ErrorIs(t, err, drwa.ErrHolderDecisionAdmission)
	require.False(t, marked)
	require.Zero(t, epoch)
	require.Nil(t, eligible)
	require.Nil(t, cleared)
	replacement, err := node.pcf.newDRWAFinalityImport(node.store, &processMocks.HeaderValidatorMock{})
	require.ErrorIs(t, err, drwa.ErrHolderDecisionAdmission)
	require.Nil(t, replacement)
	require.Same(t, policy, a.NativeHolderPolicy())
	require.Same(t, owner, node.pcf.drwaFinalityImport)
	after, err := node.store.RootHash()
	require.NoError(t, err)
	require.Equal(t, before, after)
	require.Equal(t, journal, node.store.JournalLen())
}

// A classified factory cannot publish its original native current owner
// when the actual setup owner is missing. No other owner may replace it.
func TestQualF2NativeHolderPolicyFactoryRefusesMissingSetup(t *testing.T) {
	node := newF2NativeHolderPolicyFactory(t)
	require.NotNil(t, node.pcf.drwaSetupShard)
	node.pcf.drwaSetupShard = nil
	before, err := node.store.RootHash()
	require.NoError(t, err)
	journal := node.store.JournalLen()
	owner, err := node.pcf.newDRWAFinalityImport(node.store, &processMocks.HeaderValidatorMock{})
	require.ErrorIs(t, err, drwa.ErrHolderDecisionAdmission)
	require.Nil(t, owner)
	require.Nil(t, node.pcf.drwaFinalityImport)
	after, err := node.store.RootHash()
	require.NoError(t, err)
	require.Equal(t, before, after)
	require.Equal(t, journal, node.store.JournalLen())
}
