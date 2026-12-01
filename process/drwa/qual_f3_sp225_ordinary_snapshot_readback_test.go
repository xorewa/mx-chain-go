package drwa

import (
	"testing"

	"github.com/stretchr/testify/require"
)

// The read-only classifier must preserve ordinary classifications across
// successive committed empty candidates. This is a local positive readback
// using the existing native genesis fixture, not a new execution route.
func TestQualF3SP225OrdinaryClassificationsRemainReadOnly(t *testing.T) {
	f := qualSP225NewMeta(t, true)
	initialUser, err := f.user.RootHash()
	require.NoError(t, err)
	initialPeer, err := f.peer.RootHash()
	require.NoError(t, err)
	ordinary := [][]byte{[]byte("ALPHA-abcdef"), []byte("BETA-012345")}
	readOnly := f.owner.ReadOnlyClassifier(f.user, f.peer)
	require.NoError(t, readOnly.ValidateAccounts(f.user, f.peer))

	for i := 0; i < 3; i++ {
		require.NoError(t, f.owner.BeginExecution())
		for _, id := range ordinary {
			regulated, err := f.owner.ClassifyToken(id)
			require.NoError(t, err)
			require.False(t, regulated)
		}
		require.Zero(t, f.user.JournalLen())
		require.Zero(t, f.peer.JournalLen())
		require.Equal(t, initialUser, f.commit(t))

		for _, id := range ordinary {
			regulated, err := readOnly.ClassifyToken(id)
			require.NoError(t, err)
			require.False(t, regulated)
		}
		actualUser, err := f.user.RootHash()
		require.NoError(t, err)
		actualPeer, err := f.peer.RootHash()
		require.NoError(t, err)
		require.Equal(t, initialUser, actualUser)
		require.Equal(t, initialPeer, actualPeer)
		require.Zero(t, f.user.JournalLen())
		require.Zero(t, f.peer.JournalLen())
	}
}
