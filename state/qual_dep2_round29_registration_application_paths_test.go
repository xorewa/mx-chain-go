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

// TEST ONLY opaque account-trie item, deliberately not a valid LEG. The
// state reader is only a native byte/path service. No caller uses this
// value as registration history, an applied effect or an authority.
func TestDep2Round29RegistrationApplicationPathsNativeReadOnlyBudget(t *testing.T) {
	db, main, _ := qualA19OpenAccounts(t, filepath.Join(t.TempDir(), "paths"), nil, nil)
	key := append([]byte(common.DRWAAdminAppliedPrefix), blake2b.NewBlake2b().Compute("test-only opaque trie path")...)
	data := []byte("not an admin envelope; native trie test only")
	account, err := db.LoadAccount(core.SystemAccountAddress)
	require.NoError(t, err)
	user := account.(state.UserAccountHandler)
	require.NoError(t, user.SaveKeyValue(key, data))
	require.NoError(t, db.SaveAccount(user))
	wantRoot, err := db.RootHash()
	require.NoError(t, err)
	journal := db.JournalLen()
	require.Positive(t, journal)

	wantAccount, _, err := main.GetProof(core.SystemAccountAddress)
	require.NoError(t, err)
	require.NotEmpty(t, wantAccount)
	user, ok := account.(state.UserAccountHandler)
	require.True(t, ok)
	child := user.DataTrie().(common.Trie)
	wantData, _, err := child.GetProof(key)
	require.NoError(t, err)
	require.NotEmpty(t, wantData)
	budget := 0
	for _, path := range [][][]byte{wantAccount, wantData} {
		for _, node := range path {
			budget += len(node)
		}
	}
	require.Positive(t, budget)
	stable := func() {
		t.Helper()
		root, e := db.RootHash()
		require.NoError(t, e)
		require.Equal(t, wantRoot, root)
		require.Equal(t, journal, db.JournalLen())
	}
	root, accountPath, dataPath, err := db.ReadRegistrationApplicationPaths(key, budget)
	require.NoError(t, err)
	require.Equal(t, wantRoot, root)
	require.Equal(t, wantAccount, accountPath)
	require.Equal(t, wantData, dataPath)
	valid, err := main.VerifyProof(wantRoot, core.SystemAccountAddress, accountPath)
	require.NoError(t, err)
	require.True(t, valid)
	childRoot, err := child.RootHash()
	require.NoError(t, err)
	valid, err = child.VerifyProof(childRoot, key, dataPath)
	require.NoError(t, err)
	require.True(t, valid)
	got, _, err := user.RetrieveValue(key)
	require.NoError(t, err)
	require.Equal(t, data, got)
	stable()

	// Returned path/root bytes are detached from the pending store and
	// from each other. Mutating the test's copies cannot alter native state.
	root[0] ^= 1
	accountPath[0][0] ^= 1
	dataPath[0][0] ^= 1
	againRoot, againAccount, againData, err := db.ReadRegistrationApplicationPaths(key, budget)
	require.NoError(t, err)
	require.Equal(t, wantRoot, againRoot)
	require.Equal(t, wantAccount, againAccount)
	require.Equal(t, wantData, againData)
	stable()

	for _, limit := range []int{1, budget - 1} {
		r, a, d, e := db.ReadRegistrationApplicationPaths(key, limit)
		require.EqualError(t, e, "native registration application paths unavailable")
		require.Nil(t, r)
		require.Nil(t, a)
		require.Nil(t, d)
		stable()
	}
	committed, err := db.Commit()
	require.NoError(t, err)
	require.True(t, bytes.Equal(wantRoot, committed))
	require.Zero(t, db.JournalLen())
	// The same item on a committed root is not a pending application.
	root, accountPath, dataPath, err = db.ReadRegistrationApplicationPaths(key, budget)
	require.EqualError(t, err, "native registration application paths unavailable")
	require.Nil(t, root)
	require.Nil(t, accountPath)
	require.Nil(t, dataPath)
	got, err = db.RootHash()
	require.NoError(t, err)
	require.Equal(t, committed, got)
}
