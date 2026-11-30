package accounts_test

import (
	"math/big"
	"testing"

	"github.com/multiversx/mx-chain-go/state/accounts"
	testTrie "github.com/multiversx/mx-chain-go/testscommon/trie"
	"github.com/stretchr/testify/require"
)

// Ordinary account-record storage and readback, without executing any code.
func TestQualSP218OrdinaryAccountRecordFields(t *testing.T) {
	ac, err := accounts.NewUserAccount([]byte("ordinary-account"), &testTrie.DataTrieTrackerStub{}, &testTrie.TrieLeafParserStub{})
	require.NoError(t, err)
	require.NotNil(t, ac)
	require.False(t, ac.IsInterfaceNil())
	require.False(t, ac.HasNewCode())
	ac.SetUserName([]byte("ordinary"))
	require.Equal(t, []byte("ordinary"), ac.GetUserName())
	ac.SetCodeMetadata([]byte{0, 0})
	require.Equal(t, []byte{0, 0}, ac.GetCodeMetadata())
	ac.SetCode([]byte("stored-not-executed"))
	require.True(t, ac.HasNewCode())
	require.Equal(t, []byte("stored-not-executed"), ac.GetCode())
	ac.AddToDeveloperReward(big.NewInt(17))
	require.Equal(t, big.NewInt(17), ac.GetDeveloperReward())
	require.NotNil(t, ac.AccountDataHandler())
	require.NotNil(t, ac.GetLeavesParser())
}
