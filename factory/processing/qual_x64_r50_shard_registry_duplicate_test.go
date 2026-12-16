package processing

import (
	"testing"

	"github.com/multiversx/mx-chain-go/process/drwa"
	"github.com/multiversx/mx-chain-go/testscommon/integrationtests"
	"github.com/stretchr/testify/require"
)

func TestQualX64R50ShardRegistryRefusesOccupiedDeltaNameBeforePublishingSource(t *testing.T) {
	node := qualSP225ShardNode(t, true, nil)
	root, err := node.store.RootHash()
	require.NoError(t, err)
	journal := node.store.JournalLen()
	second := qualSP225Factory(t, 0, true, node.store, integrationtests.CreateInMemoryShardAccountsDB())
	builtIns := qualSP225BuiltIns(t, second, node.store).BuiltInFunctionContainer()
	occupied, err := drwa.NewShardRegistry(node.store, 0)
	require.NoError(t, err)
	priorDelta := occupied.DeltaFunction()
	require.NoError(t, builtIns.Add(drwa.RegistryDeltaFunctionName, priorDelta))
	handler, err := second.installDRWAShardRegistry(node.store, builtIns)
	require.Error(t, err, "a delta name already owned by another registry must refuse this factory")
	require.Nil(t, handler)
	require.Nil(t, second.drwaShardRegistrySource)
	require.Nil(t, second.drwaAdminEffectDestination)
	retained, err := builtIns.Get(drwa.RegistryDeltaFunctionName)
	require.NoError(t, err)
	require.Same(t, priorDelta, retained, "failure cannot replace the prior delta owner")
	after, err := node.store.RootHash()
	require.NoError(t, err)
	require.Equal(t, root, after)
	require.Equal(t, journal, node.store.JournalLen())

	ordinary := qualSP225Factory(t, 0, false, node.store, integrationtests.CreateInMemoryShardAccountsDB())
	require.NoError(t, ordinary.AttachDRWARootReplicaCarrier(&drwa.RootNativeReplicaCarrier{}))
	require.ErrorIs(t, ordinary.installDRWARootReplicaCarrier(node.store, builtIns), drwa.ErrRootEffectivity,
		"an ordinary node cannot publish an attached DRWA replica carrier")

	// The registry delta itself can be reserved, yet a detached root replica
	// carrier must still refuse the assembly before its classifier is exposed.
	second = qualSP225Factory(t, 0, true, node.store, integrationtests.CreateInMemoryShardAccountsDB())
	builtIns = qualSP225BuiltIns(t, second, node.store).BuiltInFunctionContainer()
	require.NoError(t, second.AttachDRWARootReplicaCarrier(&drwa.RootNativeReplicaCarrier{}))
	handler, err = second.installDRWAShardRegistry(node.store, builtIns)
	require.ErrorIs(t, err, drwa.ErrRootEffectivity)
	require.Nil(t, handler)
	require.Nil(t, second.drwaShardRegistrySource)
	require.Nil(t, second.drwaAdminEffectDestination)
	after, err = node.store.RootHash()
	require.NoError(t, err)
	require.Equal(t, root, after)
	require.Equal(t, journal, node.store.JournalLen())
}
