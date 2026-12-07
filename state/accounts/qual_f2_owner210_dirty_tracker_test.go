package accounts_test

import (
	"testing"

	"github.com/multiversx/mx-chain-go/common"
	"github.com/multiversx/mx-chain-go/state/accounts"
	"github.com/multiversx/mx-chain-go/state/trackableDataTrie"
	"github.com/multiversx/mx-chain-go/testscommon/enableEpochsHandlerMock"
	"github.com/multiversx/mx-chain-go/testscommon/hashingMocks"
	"github.com/multiversx/mx-chain-go/testscommon/marshallerMock"
	stateMock "github.com/multiversx/mx-chain-go/testscommon/state"
	testTrie "github.com/multiversx/mx-chain-go/testscommon/trie"
	"github.com/stretchr/testify/require"
)

func TestQualF2Owner210AccountReportsActualNativePendingKey(t *testing.T) {
	address := []byte("native tracking fixture")
	key := []byte(common.DRWANetworkPlaneHeadKey)
	native, err := trackableDataTrie.NewTrackableDataTrie(address, &hashingMocks.HasherMock{}, &marshallerMock.MarshalizerMock{},
		enableEpochsHandlerMock.NewEnableEpochsHandlerStub(), &stateMock.StateAccessesCollectorStub{})
	require.NoError(t, err)
	account, err := accounts.NewUserAccount(address, native, &testTrie.TrieLeafParserStub{})
	require.NoError(t, err)
	dirty, qualified := account.HasDirtyDataKey(key)
	require.False(t, dirty)
	require.True(t, qualified)
	require.NoError(t, account.SaveKeyValue(key, nil))
	dirty, qualified = account.HasDirtyDataKey(key)
	require.True(t, dirty)
	require.True(t, qualified)
	ordinaryTracker, err := accounts.NewUserAccount(address, &testTrie.DataTrieTrackerStub{}, &testTrie.TrieLeafParserStub{})
	require.NoError(t, err)
	dirty, qualified = ordinaryTracker.HasDirtyDataKey(key)
	require.False(t, dirty)
	require.False(t, qualified)
}
