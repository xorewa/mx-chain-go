package processing

import (
	"testing"

	"github.com/multiversx/mx-chain-go/process/drwa"
	consensusMock "github.com/multiversx/mx-chain-go/testscommon/consensus"
	"github.com/multiversx/mx-chain-go/testscommon/processMocks"
	"github.com/stretchr/testify/require"
)

// The production factory owns the writer and both registered native classes;
// ordinary construction remains unchanged. No lawful class facts are claimed
// by an ordinary initialization of the writer itself.
func TestQualF1SP242NativeWriterOwnerInstallation(t *testing.T) {
	ordinary := qualSP238SShardNode(t, false)
	owner, err := ordinary.pcf.newDRWAFinalityImport(ordinary.store, &processMocks.HeaderValidatorMock{})
	require.NoError(t, err)
	require.Nil(t, owner)
	require.Nil(t, ordinary.pcf.DRWAHolderNativeWriter())

	node := qualSP238SShardNode(t, true)
	node.pcf.drwaHeaderProofVerifier = &consensusMock.HeaderSigVerifierMock{}
	node.pcf.bootstrapComponents = &qualSP222Bootstrap{coordinator: node.pcf.bootstrapComponents.ShardCoordinator()}
	before, err := node.store.RootHash()
	require.NoError(t, err)
	journal := node.store.JournalLen()
	owner, err = node.pcf.newDRWAFinalityImport(node.store, &processMocks.HeaderValidatorMock{})
	require.NoError(t, err)
	require.Same(t, owner, node.pcf.drwaFinalityImport)
	writer := node.pcf.DRWAHolderNativeWriter()
	require.NotNil(t, writer)
	classes := writer.FinalityClasses()
	require.Len(t, classes, 2)
	require.Contains(t, classes, drwa.HolderDecisionKeyPrefix)
	require.ErrorIs(t, writer.BindClassOwners(nil, nil), drwa.ErrHolderDecisionAdmission)
	replacement, err := node.pcf.newDRWAFinalityImport(node.store, &processMocks.HeaderValidatorMock{})
	require.ErrorIs(t, err, drwa.ErrHolderDecisionAdmission)
	require.Nil(t, replacement)
	require.Same(t, writer, node.pcf.DRWAHolderNativeWriter())
	after, err := node.store.RootHash()
	require.NoError(t, err)
	require.Equal(t, before, after)
	require.Equal(t, journal, node.store.JournalLen())
}
