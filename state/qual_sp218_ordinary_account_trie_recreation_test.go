package state_test

import (
	"bytes"
	"testing"

	"github.com/multiversx/mx-chain-go/state"
	"github.com/stretchr/testify/require"
)

// A legitimate ordinary user record with its own data trie is persisted,
// then reopened from the main-root snapshot. No DRWA or protected store.
func TestQualSP218OrdinaryAccountDataTrieRecreation(t *testing.T) {
	t.Parallel()
	_, adb := getDefaultTrieAndAccountsDb()
	t.Cleanup(func() { require.NoError(t, adb.Close()) })

	address := bytes.Repeat([]byte{0x42}, 32)
	account, err := adb.LoadAccount(address)
	require.NoError(t, err)
	user := account.(state.UserAccountHandler)
	require.NoError(t, user.SaveKeyValue([]byte("ordinary-key"), []byte("ordinary-value")))
	require.NoError(t, adb.SaveAccount(user))
	mainRoot, err := adb.Commit()
	require.NoError(t, err)
	require.NotEmpty(t, mainRoot)

	saved, err := adb.LoadAccount(address)
	require.NoError(t, err)
	dataRoot := bytes.Clone(saved.(state.UserAccountHandler).GetRootHash())
	require.NotEmpty(t, dataRoot)
	require.NotEqual(t, mainRoot, dataRoot)

	tries, err := adb.RecreateAllTries(mainRoot)
	require.NoError(t, err)
	require.Len(t, tries, 2)
	for _, root := range [][]byte{mainRoot, dataRoot} {
		tr := tries[string(root)]
		require.NotNil(t, tr)
		got, err := tr.RootHash()
		require.NoError(t, err)
		require.Equal(t, root, got)
	}
}
