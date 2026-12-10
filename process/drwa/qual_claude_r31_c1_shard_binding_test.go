package drwa

import (
	"bytes"
	"testing"

	"github.com/multiversx/mx-chain-core-go/data/block"
	"github.com/multiversx/mx-chain-go/config"
	"github.com/stretchr/testify/require"
)

// C1-057 (nativeInitialShardHistory.go:57): without the local native prior
// reader the binding helper is refused as its own ErrFinalityImport.
// C1-059 (nativeInitialShardHistory.go:58): a newly registered release
// mechanism invalidates the INITIAL-only shard history binding.
func TestQualClaudeR31C1ShardHistoryBindingPrerequisites(t *testing.T) {
	x := newQualR31C1Shard(t, nil)
	require.NoError(t, x.verify(x.previous))
	prior := x.f.holderPrior
	x.f.holderPrior = nil
	binding, err := x.f.nativeInitialShardHistoryBinding(x.ctx)
	require.ErrorIs(t, err, ErrFinalityImport)
	require.Zero(t, binding.Shard)
	require.ErrorIs(t, x.verify(x.previous), ErrFinalityImport)
	x.f.holderPrior = prior
	require.NoError(t, x.verify(x.previous))

	family := convergenceFamilies[ConvergenceFamilyRoot]
	convergenceFamilies[networkPlaneFamily] = family
	func() {
		defer delete(convergenceFamilies, networkPlaneFamily)
		require.False(t, x.f.initialProfileConstructionAllowed())
		x.source.reset()
		require.ErrorIs(t, x.verify(x.previous), ErrFinalityImport)
		require.Empty(t, x.source.requests)
	}()
	x.f.args.MetaControlInitial.Minimum.ActionClasses = []config.DRWAActionClass{{Name: networkReleaseClass, SubjectKind: 4}}
	x.source.reset()
	require.ErrorIs(t, x.verify(x.previous), ErrFinalityImport)
	require.Empty(t, x.source.requests)
	x.f.args.MetaControlInitial.Minimum.ActionClasses = nil
	require.NoError(t, x.verify(x.previous))
}

// C1-086b (nativeInitialShardHistory.go:147-149): the local INITIAL binding
// (domain and deployment) is re-observed after all detached reads, even when
// the executing block is unchanged. Here a second labelled deployment with
// the same genesis state but another genesis header is installed on the
// last retained read.
func TestQualClaudeR31C1BindingReobservedAfterReads(t *testing.T) {
	x := newQualR31C1Shard(t, nil)
	require.NoError(t, x.verify(x.previous))
	other := &block.MetaBlock{Nonce: 0, Round: 1, ChainID: x.chainID, RootHash: x.genesisRoot, RandSeed: []byte("g-qual-r31-other")}
	second := f2InitialDeploymentFixture(t, x.args, other, x.chainID)
	require.NotEqual(t, x.binding.Domain, second.Domain())
	savedIdentity, savedDomain, savedSource := x.f.args.InitialPlaneDeploymentIdentity, x.f.args.HolderPriorDomain, x.f.args.MetaControlInitial.DomainSource
	restore := func() {
		x.f.args.InitialPlaneDeploymentIdentity, x.f.args.HolderPriorDomain = savedIdentity, savedDomain
		x.f.args.MetaControlInitial.DomainSource = savedSource
	}
	defer restore()
	switchDeployment := func() {
		x.f.args.InitialPlaneDeploymentIdentity = func() *DeploymentIdentity { return second }
		x.f.args.HolderPriorDomain = second.Domain
		x.f.args.MetaControlInitial.DomainSource = second.Domain
	}
	// The second deployment is itself a valid INITIAL binding.
	switchDeployment()
	switched, err := x.f.nativeInitialShardHistoryBinding(x.ctx)
	require.NoError(t, err)
	require.False(t, switched.equal(x.binding))
	restore()

	x.source.reset()
	x.source.afterRead = func(hash []byte) {
		if bytes.Equal(hash, x.binding.GenesisHash) {
			switchDeployment()
		}
	}
	require.ErrorIs(t, x.verify(x.previous), ErrFinalityImport)
	require.Equal(t, 1, x.source.counts[string(x.binding.GenesisHash)])
	x.source.reset()
	restore()
	require.NoError(t, x.verify(x.previous))
}

// Test-only integrity verifier bound to another chain identifier; it checks
