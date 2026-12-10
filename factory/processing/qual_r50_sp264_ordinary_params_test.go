package processing

import (
	"testing"

	"github.com/multiversx/mx-chain-core-go/core"
	"github.com/multiversx/mx-chain-go/sharding"
	"github.com/multiversx/mx-chain-go/testscommon/integrationtests"
	"github.com/multiversx/mx-chain-go/testscommon/processMocks"
	"github.com/stretchr/testify/require"
)

// The ordinary metachain factory must return before any active-profile
// lookup or header-time owner is needed.
func TestQualR50SP264OrdinaryMetaHasNoProfileOwner(t *testing.T) {
	pcf, _ := qualSP222Factory(t)
	coordinator, err := sharding.NewMultiShardCoordinator(3, core.MetachainShardId)
	require.NoError(t, err)
	pcf.bootstrapComponents = &qualSP222Bootstrap{coordinator: coordinator}
	require.Nil(t, pcf.drwaConfigurationCandidate)
	require.Nil(t, pcf.drwaInitialProgrammeStartup)
	require.Nil(t, pcf.drwaMetaHeaderTime.source)
	accounts := integrationtests.CreateInMemoryShardAccountsDB()
	before, err := accounts.RootHash()
	require.NoError(t, err)
	journal := accounts.JournalLen()

	owner, err := pcf.newDRWAFinalityImport(accounts, &processMocks.HeaderValidatorMock{})
	require.NoError(t, err)
	require.Nil(t, owner)
	require.Nil(t, pcf.drwaFinalityImport)

	after, err := accounts.RootHash()
	require.NoError(t, err)
	require.Equal(t, before, after)
	require.Equal(t, journal, accounts.JournalLen())
}
