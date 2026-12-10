package state_test

import (
	"bytes"
	"errors"
	"path/filepath"
	"testing"

	"github.com/multiversx/mx-chain-core-go/core"
	"github.com/multiversx/mx-chain-go/common"
	"github.com/multiversx/mx-chain-go/common/holders"
	"github.com/multiversx/mx-chain-go/state"
	"github.com/stretchr/testify/require"
)

// A legitimate local history edit may have no business input ready yet.
// Observe the actual native derive owner returning that application result,
// then the same normal edit successfully completing when the input arrives.
func TestQualR38SP220NativeHistoryPending(t *testing.T) {
	address := bytes.Repeat([]byte{1}, 32)
	locator := []byte(core.ProtectedKeyPrefix + "fixture/history/pending")
	key := []byte("history")
	value := []byte("ready")
	decode := func(owner, recordKey, record []byte) ([]byte, error) {
		if !bytes.Equal(owner, address) || !bytes.Equal(recordKey, locator) || len(record) != 32 {
			return nil, errors.New("unavailable local history")
		}
		return bytes.Clone(record), nil
	}
	db, main, _ := qualA19OpenAccounts(t, filepath.Join(t.TempDir(), "history"), decode, nil)
	account, err := db.LoadAccount(address)
	require.NoError(t, err)
	require.NoError(t, account.(state.UserAccountHandler).SaveKeyValue(locator, common.EmptyTrieHash))
	require.NoError(t, db.SaveAccount(account))
	parent, err := db.Commit()
	require.NoError(t, err)
	// The detached derivation owner has no new local history value until
	// the ordinary application marks its input ready.
	notReady := errors.New("local history input pending")
	ready := false
	derive := func(leaves []core.TrieData) ([]core.TrieData, error) {
		require.Len(t, leaves, 1)
		require.Equal(t, key, leaves[0].Key)
		require.Empty(t, leaves[0].Value)
		if !ready {
			return nil, notReady
		}
		return []core.TrieData{{Key: key, Value: value, Version: core.NotSpecified}}, nil
	}
	encode := func(root []byte) ([]byte, error) { return bytes.Clone(root), nil }
	_, err = db.StageDerivedProtectedChildTrie(address, locator, common.EmptyTrieHash, [][]byte{key}, derive, encode)
	require.ErrorIs(t, err, notReady)
	root, err := db.RootHash()
	require.NoError(t, err)
	require.Equal(t, parent, root)
	require.Zero(t, db.JournalLen())

	ready = true
	expected, err := main.Recreate(holders.NewDefaultRootHashesHolder(common.EmptyTrieHash))
	require.NoError(t, err)
	require.NoError(t, expected.Update(key, value))
	want, err := expected.RootHash()
	require.NoError(t, err)
	actual, err := db.StageDerivedProtectedChildTrie(address, locator, common.EmptyTrieHash, [][]byte{key}, derive, encode)
	require.NoError(t, err)
	require.Equal(t, want, actual)
	committed, err := db.Commit()
	require.NoError(t, err)
	require.NotEqual(t, parent, committed)
	result, err := db.ReadProtectedChildLeaves(address, locator, actual, [][]byte{key})
	require.NoError(t, err)
	require.Equal(t, []core.TrieData{{Key: key, Value: value, Version: core.NotSpecified}}, result)
	require.Zero(t, db.JournalLen())
}
