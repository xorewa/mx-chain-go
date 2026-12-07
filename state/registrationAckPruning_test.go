package state_test

import (
	"errors"
	"testing"
	"time"

	"github.com/multiversx/mx-chain-go/common"
	"github.com/multiversx/mx-chain-go/state"
	"github.com/stretchr/testify/require"
)

func TestRegistrationAckNativePruningOnlyHeldPath(t *testing.T) {
	tr, adb := getDefaultTrieAndAccountsDb()
	require.NoError(t, tr.Update([]byte("doe"), []byte("reindeer")))
	require.NoError(t, tr.Update([]byte("dog"), []byte("puppy")))
	require.NoError(t, tr.Update([]byte("ddog"), []byte("cat")))
	require.NoError(t, tr.Commit())
	oldRoot, err := tr.RootHash()
	require.NoError(t, err)
	require.NoError(t, tr.Update([]byte("dog"), []byte("doee")))
	oldHashes := tr.GetObsoleteHashes()
	require.Greater(t, len(oldHashes), 1)
	_, err = adb.Commit()
	require.NoError(t, err)

	var held common.ModifiedHashes
	require.Error(t, adb.BindRegistrationAckRetainedNodes(nil))
	require.NoError(t, adb.BindRegistrationAckRetainedNodes(func() (common.ModifiedHashes, error) { return held, nil }))
	require.Error(t, adb.BindRegistrationAckRetainedNodes(func() (common.ModifiedHashes, error) {
		return nil, errors.New("unexpected replacement")
	}))
	held = common.ModifiedHashes{string(oldHashes[0]): {}}
	adb.CancelPrune(oldRoot, state.NewRoot)
	adb.PruneTrie(oldRoot, state.OldRoot, state.NewPruningHandler(state.EnableDataRemoval))
	time.Sleep(trieDbOperationDelay)
	_, err = tr.GetStorageManager().Get(oldHashes[0])
	require.NoError(t, err, "only the actual exact retained node is preserved")
	for _, ordinary := range oldHashes[1:] {
		_, err = tr.GetStorageManager().Get(ordinary)
		require.Error(t, err, "ordinary unrelated obsolete nodes must still be pruned")
	}
}
