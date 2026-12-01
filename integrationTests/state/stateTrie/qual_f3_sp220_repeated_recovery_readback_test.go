package stateTrie

import (
	"testing"

	"github.com/stretchr/testify/require"
)

// A repeated restart of the same committed history must retain both the
// native child/account roots and the ordinary values. This reuses the
// existing P20 positive history and never constructs new mutation routes.
func TestQualF3SP220RepeatedRecoveryReadback(t *testing.T) {
	checkpoints := &sp220Checkpoints{records: map[string][]byte{}}
	disk := sp220NewDisk(t)
	store, expected, err := sp220History(t, disk, checkpoints, true)
	require.NoError(t, err)
	require.NotEmpty(t, expected.root)
	require.NotEmpty(t, expected.childRoot)
	require.NotEmpty(t, expected.leaves)
	require.NotEmpty(t, expected.ordinary)

	for i := 0; i < 3; i++ {
		require.NoError(t, store.check(expected))
		before, err := store.adb.RootHash()
		require.NoError(t, err)
		require.Equal(t, expected.root, before)
		require.Zero(t, store.adb.JournalLen())

		// Repeating the exact read without writing a new checkpoint must
		// not advance the state or create a pending account journal.
		require.NoError(t, store.check(expected))
		after, err := store.adb.RootHash()
		require.NoError(t, err)
		require.Equal(t, before, after)
		require.Zero(t, store.adb.JournalLen())

		store.close()
		if i < 2 {
			store, _ = sp220Open(t, disk, checkpoints, 8, true)
		}
	}
}
