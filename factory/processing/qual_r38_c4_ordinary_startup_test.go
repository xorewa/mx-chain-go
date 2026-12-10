package processing

import (
	"testing"

	"github.com/multiversx/mx-chain-go/testscommon/processMocks"
	"github.com/stretchr/testify/require"
)

// C4 only installs the selected reader inside classified synthetic assembly.
// Ordinary startup retains the absent importer/writer and unmodified state.
func TestQualR38C4OrdinaryStartupUnchanged(t *testing.T) {
	node := qualSP238SShardNode(t, false)
	before, err := node.store.RootHash()
	require.NoError(t, err)
	journal := node.store.JournalLen()
	owner, err := node.pcf.newDRWAFinalityImport(node.store, &processMocks.HeaderValidatorMock{})
	require.NoError(t, err)
	require.Nil(t, owner)
	require.Nil(t, node.pcf.DRWAHolderNativeWriter())
	require.Nil(t, node.pcf.drwaHolderDecisionAdmission)
	after, err := node.store.RootHash()
	require.NoError(t, err)
	require.Equal(t, before, after)
	require.Equal(t, journal, node.store.JournalLen())
}
