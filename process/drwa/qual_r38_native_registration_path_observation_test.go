package drwa

import (
	"bytes"
	"testing"

	"github.com/multiversx/mx-chain-core-go/core"
	"github.com/multiversx/mx-chain-go/common/holders"
	"github.com/multiversx/mx-chain-go/state"
	"github.com/stretchr/testify/require"
)

// Read the actual native pending registration application's paths in the
// existing synthetic local readiness world. Only the original producer
// supplies the record; no ACK, witness, accepted block or live admission
// is asserted by this local storage observation.
func TestQualR38NativeRegistrationPathObservation(t *testing.T) {
	w := sp233New(t, true)
	typeLegs, _ := w.open(core.FungibleESDT)
	_, err := w.meta.store.Commit()
	require.NoError(t, err)
	shard := w.shards[0]
	ids, err := w.readiness.Effects([]byte(sp232Token))
	require.NoError(t, err)
	require.NotEmpty(t, ids)
	key := w.appliedKey(ids[0], 0)
	_, err = shard.deliver(typeLegs[0])
	require.NoError(t, err)
	native := shard.store.AccountsAdapter.(*state.AccountsDB)
	root, journal := shard.root(), shard.store.JournalLen()
	require.Positive(t, journal)

	pendingRoot, accountPath, dataPath, err := native.ReadRegistrationApplicationPaths(key, 1<<20)
	require.NoError(t, err)
	require.Equal(t, root, pendingRoot)
	require.NotEmpty(t, accountPath)
	require.NotEmpty(t, dataPath)
	// The native reader's exact returned path size is its local byte
	// observation, not a new profile/admission limit.
	accountBytes, size := 0, 0
	for _, node := range accountPath {
		accountBytes += len(node)
	}
	size = accountBytes
	for _, node := range dataPath {
		size += len(node)
	}
	require.Greater(t, accountBytes, 1)
	require.Greater(t, size, accountBytes)
	rootAtSize, accountAtSize, dataAtSize, err := native.ReadRegistrationApplicationPaths(key, size)
	require.NoError(t, err)
	require.Equal(t, pendingRoot, rootAtSize)
	require.Equal(t, accountPath, accountAtSize)
	require.Equal(t, dataPath, dataAtSize)

	// A detached read result must not alias account/trie memory. The
	// genuine native writer's state and a second read stay byte-identical
	// after modification of only the previous caller's returned copies.
	wantRoot := bytes.Clone(pendingRoot)
	wantAccountPath := make([][]byte, len(accountPath))
	for i := range accountPath {
		wantAccountPath[i] = bytes.Clone(accountPath[i])
	}
	wantDataPath := make([][]byte, len(dataPath))
	for i := range dataPath {
		wantDataPath[i] = bytes.Clone(dataPath[i])
	}
	rootAtSize[0] ^= 1
	accountAtSize[0][0] ^= 1
	dataAtSize[0][0] ^= 1
	againRoot, againAccount, againData, err := native.ReadRegistrationApplicationPaths(key, size)
	require.NoError(t, err)
	require.Equal(t, wantRoot, againRoot)
	require.Equal(t, wantAccountPath, againAccount)
	require.Equal(t, wantDataPath, againData)
	require.Equal(t, wantRoot, pendingRoot)
	require.Equal(t, wantAccountPath, accountPath)
	require.Equal(t, wantDataPath, dataPath)
	require.Equal(t, root, shard.root())
	require.Equal(t, journal, shard.store.JournalLen())
	missingRoot, missingAccount, missingData, err := native.ReadRegistrationApplicationPaths(key, size-1)
	require.Error(t, err)
	require.Empty(t, missingRoot)
	require.Empty(t, missingAccount)
	require.Empty(t, missingData)
	// An ordinary caller may have capacity for less than just the account
	// path. No partial path is returned as usable output.
	missingRoot, missingAccount, missingData, err = native.ReadRegistrationApplicationPaths(key, accountBytes-1)
	require.Error(t, err)
	require.Empty(t, missingRoot)
	require.Empty(t, missingAccount)
	require.Empty(t, missingData)
	require.Equal(t, root, shard.root())
	require.Equal(t, journal, shard.store.JournalLen())

	shard.settle()
	require.Equal(t, pendingRoot, shard.root())
	main, err := native.GetTrie(pendingRoot)
	require.NoError(t, err)
	wantAccount, _, err := main.GetProof(core.SystemAccountAddress)
	require.NoError(t, err)
	account, err := native.GetExistingAccount(core.SystemAccountAddress)
	require.NoError(t, err)
	child, err := main.Recreate(holders.NewDefaultRootHashesHolder(account.(state.UserAccountHandler).GetRootHash()))
	require.NoError(t, err)
	wantData, _, err := child.GetProof(key)
	require.NoError(t, err)
	require.Equal(t, wantAccount, accountPath)
	require.Equal(t, wantData, dataPath)
	require.Zero(t, native.JournalLen())

	// Reopen the actual production-written shard LEG. Verify the exact
	// account and data paths using the native trie verifier against the
	// committed root, rather than a test-owned witness or record.
	reopened := qualSP224Reopen(t, shard.store)
	reopenedDB := reopened.AccountsAdapter.(*state.AccountsDB)
	// Pending-path acquisition is deliberately closed after settlement;
	// the persisted paths can instead be verified at their committed root.
	noRoot, noAccount, noData, err := reopenedDB.ReadRegistrationApplicationPaths(key, size)
	require.Error(t, err)
	require.Empty(t, noRoot)
	require.Empty(t, noAccount)
	require.Empty(t, noData)
	reopenedMain, err := reopenedDB.GetTrie(pendingRoot)
	require.NoError(t, err)
	ok, err := reopenedMain.VerifyProof(pendingRoot, core.SystemAccountAddress, accountPath)
	require.NoError(t, err)
	require.True(t, ok)
	reopenedSystem, err := reopenedDB.GetExistingAccount(core.SystemAccountAddress)
	require.NoError(t, err)
	dataRoot := reopenedSystem.(state.UserAccountHandler).GetRootHash()
	reopenedChild, err := reopenedMain.Recreate(holders.NewDefaultRootHashesHolder(dataRoot))
	require.NoError(t, err)
	ok, err = reopenedChild.VerifyProof(dataRoot, key, dataPath)
	require.NoError(t, err)
	require.True(t, ok)
	beforeValue, _, err := account.(state.UserAccountHandler).RetrieveValue(key)
	require.NoError(t, err)
	afterValue, _, err := reopenedSystem.(state.UserAccountHandler).RetrieveValue(key)
	require.NoError(t, err)
	require.NotEmpty(t, beforeValue)
	require.Equal(t, beforeValue, afterValue)
	afterRoot, afterJournal := qualSP224State(t, reopened)
	require.Equal(t, pendingRoot, afterRoot)
	require.Zero(t, afterJournal)
}
