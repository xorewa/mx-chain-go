package state_test

import (
	"bytes"
	"path/filepath"
	"testing"

	"github.com/multiversx/mx-chain-core-go/core"
	"github.com/multiversx/mx-chain-core-go/hashing/blake2b"
	"github.com/multiversx/mx-chain-go/common"
	"github.com/multiversx/mx-chain-go/state"
	"github.com/stretchr/testify/require"
)

// Synthetic test only (Claude regack coverage, 254-R4). The system-account
// item below is a labelled synthetic pending write made through the ordinary
// AccountsDB API; it is not a registration application, proof, role or
// qualification evidence. It exercises the native path read and its bounds.
func TestQualClaudeRegackSyntheticPendingApplicationPaths(t *testing.T) {
	db, _, _ := qualA19OpenAccounts(t, filepath.Join(t.TempDir(), "synthetic"), nil, nil)
	hasher := blake2b.NewBlake2b()
	key := append([]byte(common.DRWAAdminAppliedPrefix), hasher.Compute("synthetic applied item")...)
	absent := append([]byte(common.DRWAAdminAppliedPrefix), hasher.Compute("synthetic absent item")...)
	value := []byte("synthetic applied value")

	account, err := db.LoadAccount(core.SystemAccountAddress)
	require.NoError(t, err)
	require.NoError(t, account.(state.UserAccountHandler).SaveKeyValue(key, value))
	require.NoError(t, db.SaveAccount(account))
	pending, err := db.RootHash()
	require.NoError(t, err)
	journal := db.JournalLen()
	require.Positive(t, journal)

	unchanged := func() {
		t.Helper()
		after, e := db.RootHash()
		require.NoError(t, e)
		require.Equal(t, pending, after)
		require.Equal(t, journal, db.JournalLen())
	}

	root, accountPath, dataPath, err := db.ReadRegistrationApplicationPaths(key, 1<<20)
	require.NoError(t, err)
	require.Equal(t, pending, root)
	require.NotEmpty(t, accountPath)
	require.NotEmpty(t, dataPath)
	unchanged()
	accountBytes, dataBytes := 0, 0
	for _, node := range accountPath {
		require.NotEmpty(t, node)
		accountBytes += len(node)
	}
	for _, node := range dataPath {
		require.NotEmpty(t, node)
		dataBytes += len(node)
	}
	// The returned paths are detached copies: mutating them leaves a second
	// read unchanged.
	accountPath[0][0] ^= 0xff
	again, accountAgain, dataAgain, err := db.ReadRegistrationApplicationPaths(key, accountBytes+dataBytes)
	require.NoError(t, err)
	require.Equal(t, pending, again)
	require.False(t, bytes.Equal(accountPath[0], accountAgain[0]))
	require.Len(t, dataAgain, len(dataPath))
	unchanged()

	refused := func(k []byte, budget int) {
		t.Helper()
		r, ap, dp, e := db.ReadRegistrationApplicationPaths(k, budget)
		require.Error(t, e)
		require.Nil(t, r)
		require.Nil(t, ap)
		require.Nil(t, dp)
		unchanged()
	}
	// The account path alone exceeds a one-byte budget.
	refused(key, 1)
	// The account path fits exactly, but nothing remains for the data path.
	refused(key, accountBytes)
	// One byte short of both paths.
	refused(key, accountBytes+dataBytes-1)
	// A well-formed key that is not in the pending data trie has no value.
	refused(absent, 1<<20)
	// A prefixed key of the wrong length.
	refused(key[:len(key)-1], 1<<20)
	refused(append(bytes.Clone(key), 0), 1<<20)

	// After commit there is no pending journal, so the read is refused.
	committed, err := db.Commit()
	require.NoError(t, err)
	require.Equal(t, pending, committed)
	r, ap, dp, err := db.ReadRegistrationApplicationPaths(key, 1<<20)
	require.Error(t, err)
	require.Nil(t, r)
	require.Nil(t, ap)
	require.Nil(t, dp)
}
