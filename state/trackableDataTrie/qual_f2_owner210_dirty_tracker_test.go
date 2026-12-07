package trackableDataTrie_test

import (
	"testing"

	"github.com/multiversx/mx-chain-go/common"
	"github.com/multiversx/mx-chain-go/state/trackableDataTrie"
	"github.com/multiversx/mx-chain-go/testscommon/enableEpochsHandlerMock"
	"github.com/multiversx/mx-chain-go/testscommon/hashingMocks"
	"github.com/multiversx/mx-chain-go/testscommon/marshallerMock"
	stateMock "github.com/multiversx/mx-chain-go/testscommon/state"
	"github.com/stretchr/testify/require"
)

func TestQualF2Owner210NativeTrackerDistinguishesPendingDeletionFromAbsence(t *testing.T) {
	tracker, err := trackableDataTrie.NewTrackableDataTrie([]byte("native tracking fixture"), &hashingMocks.HasherMock{},
		&marshallerMock.MarshalizerMock{}, enableEpochsHandlerMock.NewEnableEpochsHandlerStub(), &stateMock.StateAccessesCollectorStub{})
	require.NoError(t, err)
	key := []byte(common.DRWANetworkPlaneHeadKey)
	ordinary := []byte("ordinary pending data")
	require.False(t, tracker.HasDirtyDataKey(key))
	require.NoError(t, tracker.SaveKeyValue(ordinary, []byte("ordinary")))
	require.True(t, tracker.HasDirtyDataKey(ordinary))
	require.False(t, tracker.HasDirtyDataKey(key))
	require.NoError(t, tracker.SaveKeyValue(key, nil))
	require.True(t, tracker.HasDirtyDataKey(key))
}
