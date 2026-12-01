package state_test

import (
	"math/big"
	"testing"

	"github.com/multiversx/mx-chain-core-go/core"
	"github.com/multiversx/mx-chain-core-go/data/esdt"
	"github.com/multiversx/mx-chain-core-go/marshal"
	"github.com/multiversx/mx-chain-go/common/holders"
	"github.com/multiversx/mx-chain-go/state"
	"github.com/stretchr/testify/require"
)

// The ordinary account data trie of each holder is rediscovered from the
// committed main trie, with its separate token balance unchanged.
func TestQualF4StdRecreateOrdinaryTokenHolderTries(t *testing.T) {
	_, db := getDefaultTrieAndAccountsDb()
	t.Cleanup(func() { require.NoError(t, db.Close()) })
	tokenKey := []byte(core.ProtectedKeyPrefix + core.ESDTKeyIdentifier + "SAMPLE-abcdef")
	codec := &marshal.GogoProtoMarshalizer{}
	type holder struct {
		address []byte
		balance int64
		root    []byte
	}
	holdersData := []holder{{address: make([]byte, 32), balance: 19}, {address: make([]byte, 32), balance: 41}}
	holdersData[0].address[0], holdersData[1].address[0] = 1, 2
	for i := range holdersData {
		h := &holdersData[i]
		acc, err := db.LoadAccount(h.address)
		require.NoError(t, err)
		user := acc.(state.UserAccountHandler)
		raw, err := codec.Marshal(&esdt.ESDigitalToken{Value: big.NewInt(h.balance)})
		require.NoError(t, err)
		require.NoError(t, user.SaveKeyValue(tokenKey, raw))
		require.NoError(t, db.SaveAccount(user))
		h.root = append([]byte(nil), user.GetRootHash()...)
		require.NotEmpty(t, h.root)
	}
	mainRoot, err := db.Commit()
	require.NoError(t, err)
	require.NotEqual(t, holdersData[0].root, holdersData[1].root)
	recreated, err := db.RecreateAllTries(mainRoot)
	require.NoError(t, err)
	require.Contains(t, recreated, string(mainRoot))
	for _, h := range holdersData {
		require.Contains(t, recreated, string(h.root))
		gotRoot, err := recreated[string(h.root)].RootHash()
		require.NoError(t, err)
		require.Equal(t, h.root, gotRoot)
	}
	require.NoError(t, db.RecreateTrie(holders.NewDefaultRootHashesHolder(mainRoot)))
	for _, h := range holdersData {
		acc, err := db.LoadAccount(h.address)
		require.NoError(t, err)
		user := acc.(state.UserAccountHandler)
		raw, _, err := user.RetrieveValue(tokenKey)
		require.NoError(t, err)
		var token esdt.ESDigitalToken
		require.NoError(t, codec.Unmarshal(&token, raw))
		require.Equal(t, big.NewInt(h.balance), token.Value)
	}
}
