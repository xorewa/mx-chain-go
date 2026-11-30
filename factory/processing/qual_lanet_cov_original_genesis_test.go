package processing_test

import (
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/multiversx/mx-chain-go/factory/mock"
	processComp "github.com/multiversx/mx-chain-go/factory/processing"
	"github.com/multiversx/mx-chain-go/process/drwa"
	"github.com/multiversx/mx-chain-go/testscommon/components"
)

// Lane T coverage (Contract §6), round 2: processComponentsFactory.Create
// L574–578 on 11a2f259ab — an original DRWA genesis start reaches the
// finalised genesis and opens the deployment identity on it.
//
// The world is the upstream shard one (components.GetProcessComponentsFactoryArgs,
// called) made an original DRWA genesis start before Create by
// processComp.LanetCovOriginalStart: the identity input and startup record of
// the SP2-59 preparation fixture (sp259GenesisPreparationFixture, called) with
// its absolute database path, its chain and genesis epoch, the identity's
// codec as the node's internal marshaller, and the stage-A initial programme
// (qualStageARaw, qualStageALimits, called). The fixture's identity commits a
// synthetic metablock (qualA77Identity: MetaBlock{Epoch: 17, RootHash:
// "synthetic root"}), not the genesis this Create produces.
//
// Expected behaviour, fixed first from Create L574–578 and
// openFinalizedDRWAGenesis (drwaNetworkIdentityStartup.go L166–198, the
// canonical-header comparison L180–182), and the attempt rule L402–408: the
// genesis is generated and finalised, the identity is then refused because it
// does not commit that genesis's metablock (ErrDeploymentIdentity), Create
// returns no components, no identity unit is written or held, and the
// attempt is marked started so that a second Create is refused before any
// genesis work.
func TestQualLanetCovOriginalGenesisStartRefusesAnIdentityOfAnotherGenesis(t *testing.T) {
	shardCoordinator := mock.NewMultiShardsCoordinatorMock(2)
	args := components.GetProcessComponentsFactoryArgs(shardCoordinator)
	t.Cleanup(func() { _ = args.State.Close() })
	pcf, err := processComp.NewProcessComponentsFactory(args)
	require.NoError(t, err)
	processComp.LanetCovOriginalStart(t, pcf)

	created, err := pcf.Create()
	require.ErrorIs(t, err, drwa.ErrDeploymentIdentity)
	require.Nil(t, created)
	unitOnDisk, ownerHolds, started := processComp.LanetCovIdentityAfter(t, pcf)
	require.False(t, unitOnDisk, "no identity unit is written for a refused genesis")
	require.False(t, ownerHolds, "the identity owner holds no unit")
	require.True(t, started, "the original attempt is marked started")

	created, err = pcf.Create()
	require.ErrorIs(t, err, drwa.ErrDeploymentIdentity, "a second original attempt is refused")
	require.Nil(t, created)
}
