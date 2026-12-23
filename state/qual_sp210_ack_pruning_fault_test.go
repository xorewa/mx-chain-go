package state_test

import (
	"errors"
	"testing"
	"time"

	"github.com/multiversx/mx-chain-go/common"
	"github.com/multiversx/mx-chain-go/state"
	"github.com/stretchr/testify/require"
)

// A failed classified ACK owner read must stop the upstream prune operation;
// it cannot silently treat the retained set as empty.
func TestQualSP210ACKPruningOwnerReadFailureStopsPrune(t *testing.T) {
	tr, adb := getDefaultTrieAndAccountsDb()
	require.NoError(t, tr.Update([]byte("doe"), []byte("reindeer")))
	require.NoError(t, tr.Update([]byte("dog"), []byte("puppy")))
	require.NoError(t, tr.Update([]byte("ddog"), []byte("cat")))
	require.NoError(t, tr.Commit())
	oldRoot, err := tr.RootHash()
	require.NoError(t, err)
	require.NoError(t, tr.Update([]byte("dog"), []byte("doee")))
	obsolete := tr.GetObsoleteHashes()
	require.Greater(t, len(obsolete), 1)
	_, err = adb.Commit()
	require.NoError(t, err)

	readFault := errors.New("classified ACK owner read fault")
	reads := 0
	require.NoError(t, adb.BindRegistrationAckRetainedNodes(func() (common.ModifiedHashes, error) {
		reads++
		return nil, readFault
	}))
	adb.CancelPrune(oldRoot, state.NewRoot)
	adb.PruneTrie(oldRoot, state.OldRoot, state.NewPruningHandler(state.EnableDataRemoval))
	require.Equal(t, 1, reads)
	time.Sleep(trieDbOperationDelay)
	for _, hash := range obsolete {
		_, err = tr.GetStorageManager().Get(hash)
		require.NoError(t, err, "owner read fault must leave every obsolete node unpruned")
	}
}
