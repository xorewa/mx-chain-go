package processing

import (
	"crypto/sha256"
	"os"
	"testing"

	"github.com/multiversx/mx-chain-core-go/core"
	"github.com/multiversx/mx-chain-go/config"
	"github.com/multiversx/mx-chain-go/process/drwa"
	"github.com/multiversx/mx-chain-go/testscommon/processMocks"
	"github.com/stretchr/testify/require"
)

// The classified shard has a parsed, pinned params artifact, but the factory
// has not yet bound its native header-time source. No resolver is published.
func TestQualR38Round31ShardProfileConstructionNeedsTime(t *testing.T) {
	node := newF2NativeHolderPolicyFactory(t)
	pcf := node.pcf
	raw, err := os.ReadFile("../../config/testdata/drwa-sp264-synthetic-params.json")
	require.NoError(t, err)
	pin := sha256.Sum256(raw)
	params, err := config.DecodeDRWAProfileParams(raw, pin)
	require.NoError(t, err)
	pcf.drwaInitialProgrammeStartup.Minimum.ProfileDigest = pin
	pcf.drwaStartupProfileParams = params
	require.Nil(t, pcf.drwaShardHeaderTime.source)
	before, err := node.store.RootHash()
	require.NoError(t, err)
	journal := node.store.JournalLen()

	owner, err := pcf.newDRWAFinalityImport(node.store, &processMocks.HeaderValidatorMock{})
	require.ErrorIs(t, err, config.ErrDRWAProfileParams)
	require.Nil(t, owner)
	require.Nil(t, pcf.drwaFinalityImport)
	require.Nil(t, pcf.drwaHolderNativeWriter)
	after, err := node.store.RootHash()
	require.NoError(t, err)
	require.Equal(t, before, after)
	require.Equal(t, journal, node.store.JournalLen())
}

// An INITIAL history source missing its authoritative committed-state reader
// must refuse even if it has a retained history owner and metachain locus.
func TestQualR38Round31InitialHistoryMissingReader(t *testing.T) {
	source := &drwaFinalityEvidence{
		history:   &nativeAcceptedHistory{shard: core.MetachainShardId},
		retention: &drwaFinalityEvidenceRetention{},
		executedRelease: func() bool {
			t.Fatal("no release read before the mandatory history reader exists")
			return false
		},
	}
	require.ErrorIs(t, source.VerifyNativeInitialPlaneHistory(
		drwa.NativeInitialPlaneBinding{Shard: core.MetachainShardId}), drwa.ErrFinalityImport)
}

// The original holder owner may only receive its native clock once. The
// factory must not publish a second params time source if that binding fails.
func TestQualR38Round31ShardSetupTimeRefusesDuplicateBinding(t *testing.T) {
	node := newF2NativeHolderPolicyFactory(t)
	pcf := node.pcf
	source, err := drwaHeaderTimeSource(node.hook, node.store)
	require.NoError(t, err)
	require.NoError(t, pcf.drwaHolderDecisionAdmission.SetHeaderTimeSource(source))
	require.Nil(t, pcf.drwaShardHeaderTime.source)
	before, err := node.store.RootHash()
	require.NoError(t, err)
	journal := node.store.JournalLen()

	require.ErrorIs(t, pcf.bindDRWASetupShardTime(node.hook, node.store), drwa.ErrHolderDecisionAdmission)
	require.Nil(t, pcf.drwaShardHeaderTime.source)
	after, err := node.store.RootHash()
	require.NoError(t, err)
	require.Equal(t, before, after)
	require.Equal(t, journal, node.store.JournalLen())
}
