package processing

import (
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/multiversx/mx-chain-go/process/drwa"
	"github.com/multiversx/mx-chain-go/testscommon"
)

// The shard's installation of the seal call brings the bootstrap-state call
// and the activation-state call with it, into the same container. A
// container that already has ANOTHER function under one of those two names
// (the seal's own name has its test in the SP2-37 install test): the
// installation returns an error and no seal owner, and with it the node's
// construction fails (what the refused installation has already added to
// that container is not asserted here: the container is not used). The
// control is a fresh container, on which the same installation succeeds and
// all three names resolve.
func TestQualSP238ShardCallsInstallationRefusesATakenName(t *testing.T) {
	n := qualSP222ShardNode(t, true)
	// SET: the three authority-body bounds, which this node's limits leave
	// unset (a node without them gets no bootstrap-state call at all).
	startup := *n.pcf.drwaInitialProgrammeStartup
	startup.Limits.FieldBytes, startup.Limits.RoleBytes, startup.Limits.Members = 2048, 64, 8
	n.pcf.drwaInitialProgrammeStartup = &startup
	for _, name := range []string{drwa.BootstrapStateFunctionName, drwa.ActivationStateFunctionName} {
		container := qualSP225BuiltIns(t, n.pcf, n.store).BuiltInFunctionContainer()
		destination, err := n.pcf.installDRWAAdminEffects(n.store, container, n.pcf.drwaShardRegistrySource)
		require.NoError(t, err, name)
		require.NoError(t, container.Add(name, destination), name)
		seal, err := n.pcf.installDRWALifecycleSeal(n.store, container, destination)
		require.Error(t, err, "%s is taken", name)
		require.Nil(t, seal, name)
	}
	container := qualSP225BuiltIns(t, n.pcf, n.store).BuiltInFunctionContainer()
	destination, err := n.pcf.installDRWAAdminEffects(n.store, container, n.pcf.drwaShardRegistrySource)
	require.NoError(t, err)
	seal, err := n.pcf.installDRWALifecycleSeal(n.store, container, destination)
	require.NoError(t, err)
	require.NotNil(t, seal)
	for _, name := range []string{drwa.LifecycleSealFunctionName, drwa.BootstrapStateFunctionName, drwa.ActivationStateFunctionName} {
		_, err = container.Get(name)
		require.NoError(t, err, name)
	}
}

// A shard node of a network with more shards than a carried effect can have
// legs (255): the shard's admin-effect destination is still created (it
// names its own shard only), and the seal's installation is refused with the
// seal owner's error - such a network gets no DRWA shard calls. The control
// is the same installation with 255 shards.
func TestQualSP238ShardCallsInstallationRefusesMoreShardsThanACarrierHasLegs(t *testing.T) {
	for shards, admitted := range map[uint32]bool{255: true, 256: false} {
		n := qualSP222ShardNode(t, true)
		n.pcf.bootstrapComponents = &qualG25Bootstrap{coordinator: &testscommon.ShardsCoordinatorMock{CurrentShard: 0, NoShards: shards}}
		container := qualSP225BuiltIns(t, n.pcf, n.store).BuiltInFunctionContainer()
		destination, err := n.pcf.installDRWAAdminEffects(n.store, container, n.pcf.drwaShardRegistrySource)
		require.NoError(t, err, "%d shards", shards)
		seal, err := n.pcf.installDRWALifecycleSeal(n.store, container, destination)
		if admitted {
			require.NoError(t, err, "%d shards", shards)
			require.NotNil(t, seal)
			continue
		}
		require.ErrorIs(t, err, drwa.ErrLifecycleSeal, "%d shards", shards)
		require.Nil(t, seal)
		_, err = container.Get(drwa.LifecycleSealFunctionName)
		require.Error(t, err, "no seal call in the container")
	}
}

// A classified synthetic shard installs the bound OPEN control observer;
// the legacy unbound representation is not accepted by this owner.
func TestQualF1Q8bSyntheticShardSealInstallation(t *testing.T) {
	n := qualSP222ShardNode(t, true)
	n.pcf.drwaActivationInputs = &drwaActivationInputs{synthetic: true, gas: 1}
	container := qualSP225BuiltIns(t, n.pcf, n.store).BuiltInFunctionContainer()
	destination, err := n.pcf.installDRWAAdminEffects(n.store, container, n.pcf.drwaShardRegistrySource)
	require.NoError(t, err)
	seal, err := n.pcf.installDRWALifecycleSeal(n.store, container, destination)
	require.NoError(t, err)
	require.NotNil(t, seal)
	journal := n.store.JournalLen()
	_, err = seal.Apply([]byte(qualSP222Fresh), 1, "OPEN", nil)
	require.ErrorIs(t, err, drwa.ErrLifecycleSeal)
	require.Equal(t, journal, n.store.JournalLen())
}
