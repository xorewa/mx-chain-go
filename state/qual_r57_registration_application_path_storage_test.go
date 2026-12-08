package state_test

import (
	"crypto/sha256"
	"path/filepath"
	"testing"

	"github.com/multiversx/mx-chain-core-go/core"
	"github.com/multiversx/mx-chain-go/common"
	"github.com/multiversx/mx-chain-go/state"
	"github.com/stretchr/testify/require"
)

// This is a local storage-reader test, not a LEG, ACK or authenticated
// registration. The separate native writer/drwa qualification establishes
// semantic provenance; this reader only observes opaque stored bytes.
func TestQualR57RegistrationApplicationPathStorage(t *testing.T) {
	db, main, _ := qualA19OpenAccounts(t, filepath.Join(t.TempDir(), "pending-path"), nil, nil)
	digest := sha256.Sum256([]byte("R57 storage-only observation"))
	key := append([]byte(common.DRWAAdminAppliedPrefix), digest[:]...)
	marker := []byte("opaque storage-only fixture; not registration evidence")

	loaded, err := db.LoadAccount(core.SystemAccountAddress)
	require.NoError(t, err)
	account := loaded.(state.UserAccountHandler)
	require.NoError(t, account.SaveKeyValue(key, marker))
	require.NoError(t, db.SaveAccount(account))
	journal := db.JournalLen()
	require.Positive(t, journal)

	// Recompute the extent independently from the real main and dirty data
	// trie rather than deriving the boundary from the reader under test.
	wantRoot, err := main.RootHash()
	require.NoError(t, err)
	wantAccount, raw, err := main.GetProof(core.SystemAccountAddress)
	require.NoError(t, err)
	require.NotEmpty(t, raw)
	require.NotEmpty(t, wantAccount)
	child, ok := account.DataTrie().(common.Trie)
	require.True(t, ok)
	childRoot, err := child.RootHash()
	require.NoError(t, err)
	require.Equal(t, account.GetRootHash(), childRoot)
	wantData, value, err := child.GetProof(key)
	require.NoError(t, err)
	require.NotEmpty(t, value)
	require.NotEmpty(t, wantData)
	held, _, err := account.RetrieveValue(key)
	require.NoError(t, err)
	require.Equal(t, marker, held)

	accountBytes := 0
	for _, node := range wantAccount {
		accountBytes += len(node)
	}
	maximumBytes := accountBytes
	for _, node := range wantData {
		maximumBytes += len(node)
	}
	require.Greater(t, accountBytes, 1)
	require.Greater(t, maximumBytes, accountBytes)

	gotRoot, gotAccount, gotData, err := db.ReadRegistrationApplicationPaths(key, maximumBytes)
	require.NoError(t, err)
	require.Equal(t, wantRoot, gotRoot)
	require.Equal(t, wantAccount, gotAccount)
	require.Equal(t, wantData, gotData)

	for _, limit := range []int{maximumBytes - 1, accountBytes - 1} {
		root, ap, dp, err := db.ReadRegistrationApplicationPaths(key, limit)
		require.Error(t, err)
		require.Nil(t, root)
		require.Nil(t, ap)
		require.Nil(t, dp)
	}

	rootAfter, err := db.RootHash()
	require.NoError(t, err)
	require.Equal(t, wantRoot, rootAfter)
	require.Equal(t, journal, db.JournalLen())

	// The observed proofs must also verify against their persisted roots.
	committed, err := db.Commit()
	require.NoError(t, err)
	require.Equal(t, wantRoot, committed)
	committedMain, err := db.GetTrie(committed)
	require.NoError(t, err)
	valid, err := committedMain.VerifyProof(committed, core.SystemAccountAddress, gotAccount)
	require.NoError(t, err)
	require.True(t, valid)
	committedChild, err := db.GetTrie(childRoot)
	require.NoError(t, err)
	valid, err = committedChild.VerifyProof(childRoot, key, gotData)
	require.NoError(t, err)
	require.True(t, valid)
	require.Zero(t, db.JournalLen())
}
