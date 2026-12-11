package state_test

import (
	"bytes"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/multiversx/mx-chain-go/state"
)

// SP2-42, Plan L562, ordinary account storage control only. No regulated
// holder, route, authority or admission is constructed by this fixture.
func TestQualFresh10SP242OrdinaryAccountRollbackReadback(t *testing.T) {
	tr, db := getDefaultTrieAndAccountsDb()
	address := bytes.Repeat([]byte{0x33}, 32)
	key := []byte("ordinary-storage")
	load := func() state.UserAccountHandler {
		account, err := db.LoadAccount(address)
		require.NoError(t, err)
		return account.(state.UserAccountHandler)
	}
	save := func(value string) {
		account := load()
		require.NoError(t, account.SaveKeyValue(key, []byte(value)))
		require.NoError(t, db.SaveAccount(account))
	}
	read := func(expected string) {
		value, _, err := load().RetrieveValue(key)
		require.NoError(t, err)
		require.Equal(t, []byte(expected), value)
	}
	snapshot := func(label string, committed bool) ([]byte, []byte) {
		root, err := db.RootHash()
		require.NoError(t, err)
		currentTrie := tr
		if committed {
			// Reverting to a committed root replaces the DB's main trie.
			// Read the actual committed trie, not the old fixture pointer.
			currentTrie, err = db.GetTrie(root)
			require.NoError(t, err)
		}
		leaf, _, err := currentTrie.Get(address)
		require.NoError(t, err)
		require.NotEmpty(t, leaf)
		t.Logf("SP242_ORDINARY_ROLLBACK %s root=%x leaf=%x journal=%d", label, root, leaf, db.JournalLen())
		return bytes.Clone(root), bytes.Clone(leaf)
	}

	save("initial")
	_, err := db.Commit()
	require.NoError(t, err)
	require.Zero(t, db.JournalLen())
	read("initial")
	initialRoot, initialLeaf := snapshot("initial", true)

	save("temporary")
	require.Positive(t, db.JournalLen())
	read("temporary")
	temporaryRoot, temporaryLeaf := snapshot("temporary", false)
	require.NotEqual(t, initialRoot, temporaryRoot)
	require.NotEqual(t, initialLeaf, temporaryLeaf)

	require.NoError(t, db.RevertToSnapshot(0))
	require.Zero(t, db.JournalLen())
	read("initial")
	restoredRoot, restoredLeaf := snapshot("restored", true)
	require.Equal(t, initialRoot, restoredRoot)
	require.Equal(t, initialLeaf, restoredLeaf)

	save("final")
	_, err = db.Commit()
	require.NoError(t, err)
	require.Zero(t, db.JournalLen())
	read("final")
	finalRoot, finalLeaf := snapshot("final", true)
	require.NotEqual(t, initialRoot, finalRoot)
	require.NotEqual(t, initialLeaf, finalLeaf)
}
