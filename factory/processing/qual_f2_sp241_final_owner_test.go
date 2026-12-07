package processing

import (
	"testing"

	"github.com/multiversx/mx-chain-go/process/drwa"
	consensusMock "github.com/multiversx/mx-chain-go/testscommon/consensus"
	"github.com/multiversx/mx-chain-go/testscommon/processMocks"
	"github.com/stretchr/testify/require"
)

// Original native finality ownership is joined by the execution-shard
// constructor without admitting any holder or adding an ordinary-node path.
func TestQualF2SP241OriginalFinalityBinding(t *testing.T) {
	ordinary := qualSP238SShardNode(t, false)
	owner, err := ordinary.pcf.newDRWAFinalityImport(ordinary.store, &processMocks.HeaderValidatorMock{})
	require.NoError(t, err)
	require.Nil(t, owner)
	require.Nil(t, ordinary.pcf.drwaHolderDecisionAdmission)

	node := qualSP238SShardNode(t, true)
	node.pcf.drwaHeaderProofVerifier = &consensusMock.HeaderSigVerifierMock{}
	node.pcf.bootstrapComponents = &qualSP222Bootstrap{coordinator: node.pcf.bootstrapComponents.ShardCoordinator()}
	before, err := node.store.RootHash()
	require.NoError(t, err)
	journal := node.store.JournalLen()
	require.ErrorIs(t, node.pcf.drwaHolderDecisionAdmission.BindLocalFinality(nil), drwa.ErrHolderDecisionAdmission)
	owner, err = node.pcf.newDRWAFinalityImport(node.store, &processMocks.HeaderValidatorMock{})
	require.NoError(t, err)
	require.Same(t, owner, node.pcf.drwaFinalityImport)
	// The factory already bound the owner; replacing it must not replace the
	// original native importer or the independently retained F07 input.
	replacement, err := node.pcf.newDRWAFinalityImport(node.store, &processMocks.HeaderValidatorMock{})
	require.ErrorIs(t, err, drwa.ErrHolderDecisionAdmission)
	require.Nil(t, replacement)
	require.Same(t, owner, node.pcf.drwaFinalityImport)

	other := qualSP238SShardNode(t, true)
	other.pcf.drwaHeaderProofVerifier = &consensusMock.HeaderSigVerifierMock{}
	other.pcf.bootstrapComponents = &qualSP222Bootstrap{coordinator: other.pcf.bootstrapComponents.ShardCoordinator()}
	otherOwner, err := other.pcf.newDRWAFinalityImport(other.store, &processMocks.HeaderValidatorMock{})
	require.NoError(t, err)
	require.ErrorIs(t, node.pcf.drwaHolderDecisionAdmission.BindLocalFinality(otherOwner.(*drwa.FinalityImport)), drwa.ErrHolderDecisionAdmission)
	_, err = node.pcf.drwaHolderDecisionAdmission.Admit(drwa.HolderDecisionRequest{
		Class: drwa.HolderEligibilityDecision, Token: []byte(qualSP222Fresh), Holder: node.sender, CEBEpoch: 1,
	})
	require.ErrorIs(t, err, drwa.ErrHolderDecisionAdmission)
	after, err := node.store.RootHash()
	require.NoError(t, err)
	require.Equal(t, before, after)
	require.Equal(t, journal, node.store.JournalLen())
}
