package state_test

import (
	"bytes"
	"path/filepath"
	"testing"

	"github.com/multiversx/mx-chain-core-go/core"
	"github.com/multiversx/mx-chain-core-go/hashing/blake2b"
	"github.com/multiversx/mx-chain-go/common"
	"github.com/multiversx/mx-chain-go/common/holders"
	"github.com/multiversx/mx-chain-go/state"
	"github.com/stretchr/testify/require"
)

// Ordinary local state has no registration application. The native read
// remains unavailable both on a committed root and during an unrelated
// ordinary pending data update; this fixture does not create a LEG.
func TestQualR38RegistrationPathOrdinaryState(t *testing.T) {
	db, _, _ := qualA19OpenAccounts(t, filepath.Join(t.TempDir(), "ordinary"), nil, nil)
	account, err := db.LoadAccount(core.SystemAccountAddress)
	require.NoError(t, err)
	require.NoError(t, account.(state.UserAccountHandler).SaveKeyValue([]byte("ordinary-snapshot-fixture"), []byte("first")))
	require.NoError(t, db.SaveAccount(account))
	committed, err := db.Commit()
	require.NoError(t, err)
	key := append([]byte(common.DRWAAdminAppliedPrefix), blake2b.NewBlake2b().Compute("no local registration application")...)
	readUnavailable := func(root []byte, journal int) {
		t.Helper()
		got, ap, dp, err := db.ReadRegistrationApplicationPaths(key, 1<<20)
		require.Error(t, err)
		require.Empty(t, got)
		require.Empty(t, ap)
		require.Empty(t, dp)
		after, err := db.RootHash()
		require.NoError(t, err)
		require.Equal(t, root, after)
		require.Equal(t, journal, db.JournalLen())
	}
	readUnavailable(committed, 0)
	account, err = db.LoadAccount(core.SystemAccountAddress)
	require.NoError(t, err)
	require.NoError(t, account.(state.UserAccountHandler).SaveKeyValue([]byte("ordinary-snapshot-fixture"), []byte("second")))
	require.NoError(t, db.SaveAccount(account))
	pending, err := db.RootHash()
	require.NoError(t, err)
	require.Positive(t, db.JournalLen())
	readUnavailable(pending, db.JournalLen())
	root, err := db.Commit()
	require.NoError(t, err)
	require.Equal(t, pending, root)
	require.Zero(t, db.JournalLen())
}

// Before an original registration application exists, normal account-only
// pending work is not registration data. Exercise the native lifecycle
// from a cold account-only store through a committed ordinary system record.
func TestQualR38RegistrationPathOrdinaryLifecycle(t *testing.T) {
	path := filepath.Join(t.TempDir(), "ordinary")
	db, _, closeState := qualA19OpenAccounts(t, path, nil, nil)
	ordinary := bytes.Repeat([]byte{1}, 32)
	key := append([]byte(common.DRWAAdminAppliedPrefix), blake2b.NewBlake2b().Compute("no local registration application")...)
	saveOrdinary := func(db *state.AccountsDB, address []byte, value string) {
		t.Helper()
		account, err := db.LoadAccount(address)
		require.NoError(t, err)
		require.NoError(t, account.(state.UserAccountHandler).SaveKeyValue([]byte("ordinary-fixture"), []byte(value)))
		require.NoError(t, db.SaveAccount(account))
	}
	unavailable := func(db *state.AccountsDB, key []byte, budget int) {
		t.Helper()
		root, err := db.RootHash()
		require.NoError(t, err)
		journal := db.JournalLen()
		result, ap, dp, err := db.ReadRegistrationApplicationPaths(key, budget)
		require.Error(t, err)
		require.Empty(t, result)
		require.Empty(t, ap)
		require.Empty(t, dp)
		after, err := db.RootHash()
		require.NoError(t, err)
		require.Equal(t, root, after)
		require.Equal(t, journal, db.JournalLen())
	}
	saveOrdinary(db, ordinary, "first")
	unavailable(db, key, 1<<20)
	unavailable(db, []byte("ordinary-fixture"), 1<<20)
	unavailable(db, key, 0)
	_, err := db.Commit()
	require.NoError(t, err)
	saveOrdinary(db, core.SystemAccountAddress, "ordinary system data")
	committed, err := db.Commit()
	require.NoError(t, err)
	closeState()
	cold, _, _ := qualA19OpenAccounts(t, path, nil, nil)
	require.NoError(t, cold.RecreateTrie(holders.NewDefaultRootHashesHolder(committed)))
	saveOrdinary(cold, ordinary, "second")
	unavailable(cold, key, 1<<20)
	require.Positive(t, cold.JournalLen())
	_, err = cold.Commit()
	require.NoError(t, err)
	require.Zero(t, cold.JournalLen())
}
