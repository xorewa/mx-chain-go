package stateTrie

import (
	"bytes"
	"testing"

	"github.com/multiversx/mx-chain-go/common/holders"
	"github.com/multiversx/mx-chain-go/state"
	"github.com/stretchr/testify/require"
)

// P20/P-05 ordinary companion: the native disk-backed account data trie
// retains its committed user-selected values across an abandoned update
// and a later successful generation. The same key in another ordinary
// account has its own value. No protected record, migration policy,
// transaction or protocol admission is constructed by this test.
func TestQualR38SP22021OrdinaryDataRollbackAcrossReopen(t *testing.T) {
	disk := sp220NewDisk(t)
	checkpoints := &sp220Checkpoints{records: map[string][]byte{}}
	store, _ := sp220Open(t, disk, checkpoints, 1, false)
	t.Cleanup(func() {
		if store != nil {
			store.close()
		}
	})
	first, second := bytes.Repeat([]byte{0x11}, 32), bytes.Repeat([]byte{0x22}, 32)
	key := []byte("inventory/report")
	otherKey := []byte("inventory/report/details")
	initial, other, detail := []byte("first generation"), []byte("second account"), []byte{0, 7, 255}

	childRoot := func(address []byte) []byte {
		t.Helper()
		account, err := store.adb.GetExistingAccount(address)
		require.NoError(t, err)
		root := bytes.Clone(account.(state.UserAccountHandler).GetRootHash())
		require.NotEmpty(t, root)
		return root
	}
	check := func(address, key, expected []byte) {
		t.Helper()
		actual, err := store.read(address, key)
		require.NoError(t, err)
		require.Equal(t, expected, actual)
	}
	reopen := func(root []byte) {
		t.Helper()
		store.close()
		store = nil
		store, _ = sp220Open(t, disk, checkpoints, 1, false)
		require.NoError(t, store.adb.RecreateTrie(holders.NewDefaultRootHashesHolder(root)))
		actual, err := store.adb.RootHash()
		require.NoError(t, err)
		require.Equal(t, root, actual)
		require.Zero(t, store.adb.JournalLen())
	}

	store.write(first, key, initial)
	store.write(first, otherKey, detail)
	store.write(second, key, other)
	base, err := store.adb.Commit()
	require.NoError(t, err)
	require.Zero(t, store.adb.JournalLen())
	firstBase, secondBase := childRoot(first), childRoot(second)
	require.NotEqual(t, firstBase, secondBase)
	check(first, key, initial)
	check(first, otherKey, detail)
	check(second, key, other)

	// Ordinary updates only: discard both pending child trie writes.
	checkpoint := store.adb.JournalLen()
	store.write(first, key, []byte("abandoned first"))
	store.write(second, key, []byte("abandoned second"))
	require.Greater(t, store.adb.JournalLen(), checkpoint)
	check(first, key, []byte("abandoned first"))
	check(second, key, []byte("abandoned second"))
	require.NoError(t, store.adb.RevertToSnapshot(checkpoint))
	require.Equal(t, checkpoint, store.adb.JournalLen())
	restored, err := store.adb.RootHash()
	require.NoError(t, err)
	require.Equal(t, base, restored)
	require.Equal(t, firstBase, childRoot(first))
	require.Equal(t, secondBase, childRoot(second))

	reopen(base)
	check(first, key, initial)
	check(first, otherKey, detail)
	check(second, key, other)
	require.Equal(t, firstBase, childRoot(first))
	require.Equal(t, secondBase, childRoot(second))

	accepted := []byte("accepted next generation")
	store.write(first, key, accepted)
	next, err := store.adb.Commit()
	require.NoError(t, err)
	require.NotEqual(t, base, next)
	nextChild := childRoot(first)
	require.NotEqual(t, firstBase, nextChild)
	require.Equal(t, secondBase, childRoot(second))
	reopen(next)
	check(first, key, accepted)
	check(first, otherKey, detail)
	check(second, key, other)
	require.Equal(t, nextChild, childRoot(first))
	require.Equal(t, secondBase, childRoot(second))
	require.Zero(t, store.adb.JournalLen())
}
