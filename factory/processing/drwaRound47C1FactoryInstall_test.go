package processing

import (
	"testing"

	"github.com/multiversx/mx-chain-core-go/core"
	"github.com/multiversx/mx-chain-core-go/data/block"
	"github.com/multiversx/mx-chain-go/process/drwa"
	"github.com/multiversx/mx-chain-go/storage"
	"github.com/multiversx/mx-chain-go/testscommon/processMocks"
	"github.com/stretchr/testify/require"
)

// The Round 47 node constructor must give a classified shard the same
// retained owner used by native INITIAL readback. An unrecorded selected
// predecessor cannot be replaced with the live tracker or an empty history.
func TestR47C1FactoryInstallsSelectedPredecessorOwner(t *testing.T) {
	pcf, accounts, settled := qualR31C1NativeHistoryFactory(t, 1)
	owner, err := pcf.newDRWAFinalityImport(accounts, &processMocks.HeaderValidatorMock{}, settled...)
	require.NoError(t, err)
	source := owner.(*drwa.FinalityImport).EvidenceRetention().(*drwaFinalityEvidence)
	require.NotNil(t, source.history)
	require.NotNil(t, source.selectedMeta)
	require.Positive(t, source.selectedMeta.maxBytes)
	require.NotNil(t, source.initialActiveProfile)
	require.True(t, source.SelectedMetaContextActive(&block.HeaderV3{ShardID: 1}))
	require.False(t, source.SelectedMetaContextActive(&block.HeaderV3{ShardID: 2}))
	missing := pcf.coreData.Hasher().Compute("unrecorded selected shard block")
	parent := pcf.coreData.Hasher().Compute("selected parent")
	_, err = source.selectedMeta.read(missing, parent, 1)
	require.ErrorIs(t, err, storage.ErrKeyNotFound)
	predecessor, err := source.NativeSelectedMetaPredecessor(drwa.NativeInitialPlaneBinding{Shard: 1})
	require.ErrorIs(t, err, drwa.ErrFinalityImport)
	require.Empty(t, predecessor)

	metaFactory, metaAccounts, metaSettled := qualR31C1NativeHistoryFactory(t, core.MetachainShardId)
	metaOwner, err := metaFactory.newDRWAFinalityImport(metaAccounts, &processMocks.HeaderValidatorMock{}, metaSettled...)
	require.NoError(t, err)
	metaSource := metaOwner.(*drwaMetaFinalityImport).FinalityImport.EvidenceRetention().(*drwaFinalityEvidence)
	require.Nil(t, metaSource.selectedMeta, "the selected shard predecessor record has no metachain writer")
}
