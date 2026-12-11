package drwa

import (
	"errors"
	"testing"

	"github.com/multiversx/mx-chain-go/vm"
	"github.com/stretchr/testify/require"
)

func TestQualF1CovSP225RollbackOwnership(t *testing.T) {
	f := qualSP225NewFaultMeta(t, nil)
	token := []byte("TOKEN-abcdef")
	userRoot, err := f.store.RootHash()
	require.NoError(t, err)
	peerRoot, err := f.peer.RootHash()
	require.NoError(t, err)
	userJournal, peerJournal := f.store.JournalLen(), f.peer.JournalLen()
	require.Zero(t, userJournal)
	require.Zero(t, peerJournal)
	unchanged := func() {
		t.Helper()
		user, rootErr := f.store.AccountsDB.RootHash()
		require.NoError(t, rootErr)
		peer, rootErr := f.peer.RootHash()
		require.NoError(t, rootErr)
		require.Equal(t, userRoot, user)
		require.Equal(t, peerRoot, peer)
		require.Equal(t, userJournal, f.store.JournalLen())
		require.Equal(t, peerJournal, f.peer.JournalLen())
	}

	// A rollback before reconstruction has no projection to discard.
	initial := f.owner.current
	require.False(t, f.owner.reconstructed)
	require.NoError(t, f.owner.RolledBack())
	require.Same(t, initial, f.owner.current)
	require.False(t, f.owner.reconstructed)
	unchanged()

	require.NoError(t, f.owner.BeginExecution())
	require.NoError(t, f.owner.RolledBack())
	require.True(t, f.owner.reconstructed)
	regulated, err := f.owner.ClassifyToken(token)
	require.NoError(t, err)
	require.False(t, regulated)
	unchanged()

	// A read failure during rollback is not a successful discard.
	current := f.owner.current
	first := errors.New("inert rollback root read failure")
	f.store.rootErr = first
	err = f.owner.RolledBack()
	require.ErrorIs(t, err, vm.ErrDRWAExecution)
	require.ErrorIs(t, err, first)
	require.False(t, f.owner.reconstructed)
	require.Same(t, current, f.owner.current)
	f.store.rootErr = nil
	unchanged()

	regulated, err = f.owner.ClassifyToken(token)
	require.False(t, regulated)
	require.ErrorIs(t, err, ErrExecutionInterrupted)
	require.ErrorIs(t, err, first)

	// A second retirement must preserve the original failure.
	second := errors.New("later retirement notification")
	f.owner.Invalidate(second)
	regulated, err = f.owner.ClassifyToken(token)
	require.False(t, regulated)
	require.ErrorIs(t, err, ErrExecutionInterrupted)
	require.ErrorIs(t, err, first)
	require.NotErrorIs(t, err, second)
	require.Same(t, current, f.owner.current)
	require.False(t, f.owner.reconstructed)
	unchanged()
}
