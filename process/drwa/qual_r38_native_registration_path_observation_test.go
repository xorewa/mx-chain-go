package drwa

import (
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
}
