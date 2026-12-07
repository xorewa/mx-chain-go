package processing

import (
	"errors"
	"testing"

	"github.com/multiversx/mx-chain-go/testscommon"
	"github.com/stretchr/testify/require"
)

func TestQualD16OrdinaryRetentionAvailability(t *testing.T) {
	shard := &testscommon.ShardsCoordinatorMock{CurrentShard: 1, NoShards: 3}
	managed := &managedProcessComponents{}
	require.Nil(t, managed.D16RetainedACKEvidence(), "uncreated components have no owner receipt")
	managed.processComponents = &processComponents{shardCoordinator: shard}
	require.Nil(t, managed.D16RetainedACKEvidence(), "ordinary unselected retention is not zero")
	owner := &drwaFinalityEvidenceRetention{hashBytes: 32, maxEntries: 4, maxBytes: 4096}
	managed.processComponents.drwaQualificationRetention = owner
	require.Nil(t, managed.D16RetainedACKEvidence(), "pending retained envelope is not empty")
	require.NoError(t, owner.decode([]byte("[]")))
	good := managed.D16RetainedACKEvidence()
	require.NotNil(t, good)
	require.Equal(t, uint64(0), *good.Scope.Count.Count)
	require.False(t, *good.Scope.Count.Present)

	// Ordinary storage availability can change while collecting an
	// aggregate report. No protected record is written or replaced.
	owner.failure = errors.New("retained report source temporarily unavailable")
	refs, err := owner.registrationAckReferences()
	require.ErrorIs(t, err, owner.failure)
	require.Nil(t, refs)
	require.Nil(t, managed.D16RetainedACKEvidence())
	owner.failure = nil
	require.Equal(t, good, managed.D16RetainedACKEvidence())
}
