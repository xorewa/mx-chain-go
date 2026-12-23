package processing

import (
	"errors"
	"testing"

	"github.com/multiversx/mx-chain-core-go/data/block"
	"github.com/multiversx/mx-chain-core-go/hashing/blake2b"
	"github.com/multiversx/mx-chain-go/config"
	factoryCore "github.com/multiversx/mx-chain-go/factory/core"
	"github.com/multiversx/mx-chain-go/process/drwa"
	storageStubs "github.com/multiversx/mx-chain-go/testscommon/storage"
	"github.com/multiversx/mx-chain-go/vm"
	"github.com/stretchr/testify/require"
)

func TestY10NativeCarrierFactoryRefusesMissingClassifier(t *testing.T) {
	pcf := &processComponentsFactory{drwaConfigurationCandidate: &factoryCore.DRWAConfigurationCandidate{},
		drwaInitialProgrammeStartup: &config.DRWAInitialProgrammeStartup{}}
	classifier, err := pcf.drwaNativeCarrierTxTypes(nil, nil)
	require.ErrorIs(t, err, drwa.ErrInvalidRegistryDelta)
	require.Nil(t, classifier)
	require.Nil(t, pcf.drwaNativeCarrierTypes, "failed wiring cannot publish a partial classifier")
}

func TestY10InitialCheckpointSpliceRequiresPendingCleanup(t *testing.T) {
	hash := blake2b.NewBlake2b()
	makeCursor := func() *initialNativeHistoryCursor {
		cursor := &initialNativeHistoryCursor{checkpointIdentity: hash.Compute("checkpoint identity"),
			ChildHash: hash.Compute("completed child"), Next: hash.Compute("next selected header"),
			CarriedDigest: hash.Compute("carried result set")}
		cursor.checkpoint = cursor.checkpointState(cursor.checkpointIdentity, 1)
		return cursor
	}
	parent := &block.HeaderV3{Nonce: 1}
	cursor := makeCursor()
	checkpoint := cursor.checkpoint
	spliced, err := (&drwaFinalityEvidence{}).afterCheckpointStep(cursor, parent, 0)
	require.NoError(t, err)
	require.True(t, spliced)
	require.Nil(t, cursor.checkpoint)
	require.Equal(t, checkpoint, cursor.anchor, "a matching verified checkpoint becomes the anchor")

	removeFault := errors.New("SYNTHETIC pending cleanup failure")
	cursor = makeCursor()
	cursor.spilled = map[string]bool{string(hash.Compute("pending target")): true}
	e := &drwaFinalityEvidence{retention: &drwaFinalityEvidenceRetention{store: &storageStubs.StorerStub{
		RemoveCalled: func([]byte) error { return removeFault },
	}}}
	spliced, err = e.afterCheckpointStep(cursor, parent, 0)
	require.False(t, spliced)
	require.ErrorIs(t, err, removeFault)
	require.Equal(t, vm.DRWANodeLocal, vm.ClassOfDRWAError(err))
	require.Nil(t, cursor.anchor, "failed cleanup cannot publish an extending anchor")
	require.Len(t, cursor.spilled, 1, "failed cleanup retains the pending obligation")
}

func TestY10InitialHistoryIdentityReadRejectsChangedNativeRecords(t *testing.T) {
	pcf, identity := sp259CommittedGenesis(t)
	unit, err := pcf.openConfiguredDRWAIdentity()
	require.NoError(t, err)
	t.Cleanup(func() { require.NoError(t, unit.Close()) })
	read := func() {
		t.Helper()
		got, readErr := pcf.drwaInitialHistoryIdentityRead()
		require.NoError(t, readErr)
		require.Equal(t, identity.Raw(), got.Raw())
	}
	read()
	for _, tc := range []struct {
		name string
		key  []byte
		want []byte
	}{
		{"deployment identity", []byte(drwa.DeploymentIdentityRecord), identity.Raw()},
		{"startup commitment", []byte(drwaStartupCommitmentKey),
			startupCommitment(pcf.drwaInitialProgrammeStartup.PredecessorConfiguration, identity.Raw(),
				pcf.drwaInitialProgrammeStartup.OriginalDatabasePath)},
	} {
		t.Run(tc.name, func(t *testing.T) {
			require.NotEmpty(t, tc.want)
			require.NoError(t, unit.db.Put(tc.key, []byte("SYNTHETIC conflicting native record")))
			defer func() { require.NoError(t, unit.db.Put(tc.key, tc.want)) }()
			got, readErr := pcf.drwaInitialHistoryIdentityRead()
			require.Nil(t, got)
			require.ErrorIs(t, readErr, drwa.ErrDeploymentIdentity)
			require.Equal(t, vm.DRWANodeLocal, vm.ClassOfDRWAError(readErr))
		})
		read()
	}
}
