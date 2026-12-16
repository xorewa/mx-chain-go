package processing

import (
	"testing"

	"github.com/multiversx/mx-chain-core-go/core"
	"github.com/multiversx/mx-chain-go/process/drwa"
	"github.com/multiversx/mx-chain-go/testscommon/integrationtests"
	"github.com/stretchr/testify/require"
)

func TestQualX64R50SelectedEmergencyRouteRequiresInstalledNativeOwners(t *testing.T) {
	user := integrationtests.CreateInMemoryShardAccountsDB()
	peer := integrationtests.CreateInMemoryShardAccountsDB()
	pcf := qualSP225Factory(t, core.MetachainShardId, true, user, peer)
	pcf.drwaEmergencyRouteSelection = &drwa.EmergencyRouteSelection{}
	require.ErrorIs(t, pcf.installDRWAEmergencyShardRoute(nil, nil), drwa.ErrEmergencyHead,
		"a selected route cannot silently accept a missing finality import")
	require.ErrorIs(t, pcf.installDRWAEmergencyShardRoute(&drwa.FinalityImport{}, nil), drwa.ErrEmergencyHead,
		"an unregistered finality import cannot supply the shard route")
	require.ErrorIs(t, pcf.installDRWAEmergencyMetaRoute(nil, nil), drwa.ErrEmergencyHead,
		"metachain assembly cannot invent a setup owner")
	pcf.drwaSetupOperations = &drwa.SetupOperations{}
	require.ErrorIs(t, pcf.installDRWAEmergencyMetaRoute(nil, nil), drwa.ErrEmergencyHead,
		"a detached setup owner cannot supply an emergency source")
}
