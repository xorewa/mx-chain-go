package state_test

import (
	"bytes"
	"errors"
	"testing"

	"github.com/multiversx/mx-chain-core-go/core"
	stateChange "github.com/multiversx/mx-chain-core-go/data/stateChange"
	"github.com/multiversx/mx-chain-go/common"
	"github.com/multiversx/mx-chain-go/common/holders"
	"github.com/multiversx/mx-chain-go/state"
	"github.com/multiversx/mx-chain-go/testscommon/integrationtests"
	"github.com/stretchr/testify/require"
)

// SP2-21 B3c H G16.H-rollback-update (tracker row SP2-21; pinned upstream
// state/trackableDataTrie/trackableDataTrie.go rollbackAppliedUpdates): when a
// data-trie update fails part way, the applied updates are rolled back with
// UpdateWithVersion and a rollback error is only logged. The account store's
// cached data trie then holds applied updates that no journal entry records,
// and a later save and commit in the same block make them canonical.
//
// On a store of a node that enforces DRWA (Part A P-05: no partially reverted
// mutation may continue or commit after a rollback failure), the store must
// treat a data trie left different from the account's last saved root as a
// failed rollback: retain it, refuse to commit, and recover only from the
// committed root. A failed update whose rollback restored the trie is an
// ordinary save error. A store of a node without DRWA keeps upstream's
// behaviour.

var errQualSixDataTrieUpdate = errors.New("labelled data trie update failure")

// qualSixFailingDataTrie lets the first update through to the real data trie
// and fails every later one, the rollback updates included (restoreFails) or
// only the second update (the rollback then restores the trie).
type qualSixFailingDataTrie struct {
	state.DataTrie
	updates      int
	restoreFails bool
}

func (d *qualSixFailingDataTrie) UpdateWithVersion(key []byte, value []byte, version core.TrieNodeVersion) error {
	d.updates++
	if d.updates == 2 || (d.updates > 2 && d.restoreFails) {
		return errQualSixDataTrieUpdate
	}
	return d.DataTrie.UpdateWithVersion(key, value, version)
}

type qualSixDataTrieCase struct {
	adb              *state.AccountsDB
	address          []byte
	keys             [][]byte
	original         [][]byte
	committedRoot    []byte
	failingTrie      *qualSixFailingDataTrie
	saveErr          error
	snapshotOfFailed int
}

func qualSixDataTrieFailedSave(t *testing.T, enforcing, restoreFails bool) *qualSixDataTrieCase {
	t.Helper()
	c := &qualSixDataTrieCase{adb: integrationtests.CreateInMemoryShardAccountsDB(), address: bytes.Repeat([]byte{0x21}, 32),
		keys: [][]byte{[]byte("ordinary-key-a"), []byte("ordinary-key-b")}, original: [][]byte{[]byte("a0"), []byte("b0")}}
	if enforcing {
		c.adb.EnforceRollbackFailure()
	}
	account, err := c.adb.LoadAccount(c.address)
	require.NoError(t, err)
	for i, key := range c.keys {
		require.NoError(t, account.(state.UserAccountHandler).SaveKeyValue(key, c.original[i]))
	}
	require.NoError(t, c.adb.SaveAccount(account))
	c.committedRoot, err = c.adb.Commit()
	require.NoError(t, err)

	// An earlier transaction of the block, so the failed one has a
	// non-zero snapshot as in block processing.
	qualSP221Credit(t, c.adb, bytes.Repeat([]byte{0x22}, 32), 1)
	c.snapshotOfFailed = c.adb.JournalLen()
	require.NotZero(t, c.snapshotOfFailed)

	account, err = c.adb.LoadAccount(c.address)
	require.NoError(t, err)
	user := account.(state.UserAccountHandler)
	c.failingTrie = &qualSixFailingDataTrie{DataTrie: user.DataTrie().(state.DataTrie), restoreFails: restoreFails}
	user.SetDataTrie(c.failingTrie)
	require.NoError(t, user.SaveKeyValue(c.keys[0], []byte("a1")))
	require.NoError(t, user.SaveKeyValue(c.keys[1], []byte("b1")))
	c.saveErr = c.adb.SaveAccount(user)
	require.ErrorIs(t, c.saveErr, errQualSixDataTrieUpdate, "the save error reaches the caller")
	if restoreFails {
		require.Greater(t, c.failingTrie.updates, 2, "the rollback updates ran and failed")
	} else {
		require.Equal(t, 3, c.failingTrie.updates, "one applied update, one failed, one restoring rollback update")
	}

	// The caller reverts the failed transaction (processV2 failure path).
	return c
}

func (c *qualSixDataTrieCase) values(t *testing.T) [][]byte {
	t.Helper()
	account, err := c.adb.LoadAccount(c.address)
	require.NoError(t, err)
	var out [][]byte
	for _, key := range c.keys {
		value, _, retrieveErr := account.(state.UserAccountHandler).RetrieveValue(key)
		require.NoError(t, retrieveErr)
		out = append(out, bytes.Clone(value))
	}
	return out
}

// A later transaction of the same block saves the account again with an
// unrelated change, then the block commits.
func (c *qualSixDataTrieCase) laterSaveAndCommit(t *testing.T) ([]byte, error) {
	t.Helper()
	account, err := c.adb.LoadAccount(c.address)
	require.NoError(t, err)
	require.NoError(t, account.(state.UserAccountHandler).SaveKeyValue([]byte("ordinary-key-c"), []byte("c1")))
	if saveErr := c.adb.SaveAccount(account); saveErr != nil {
		return nil, saveErr
	}
	return c.adb.Commit()
}

func TestQualSixSP221DataTrieRollbackFailureOnEnforcingStore(t *testing.T) {
	c := qualSixDataTrieFailedSave(t, true, true)
	failure := c.adb.RollbackFailure()
	require.ErrorIs(t, failure, state.ErrRollbackFailed, "an unrestored data trie is a failed rollback")
	require.ErrorIs(t, failure, errQualSixDataTrieUpdate, "the original update error is retained")
	require.NoError(t, c.adb.RevertToSnapshot(c.snapshotOfFailed), "the journal of the failed transaction reverts")
	require.Same(t, failure, c.adb.RollbackFailure(), "the journal revert cannot restore the unjournaled data trie")

	committed, err := c.laterSaveAndCommit(t)
	require.Nil(t, committed)
	require.ErrorIs(t, err, state.ErrRollbackFailed, "no later save or commit continues from the partial data trie")

	require.NoError(t, c.adb.RecreateTrie(holders.NewDefaultRootHashesHolder(c.committedRoot)))
	require.NoError(t, c.adb.RollbackFailure())
	require.Equal(t, c.original, c.values(t), "the permitted recovery reads the committed values")
}

func TestQualSixSP221DataTrieRestoredRollbackStaysOrdinaryError(t *testing.T) {
	c := qualSixDataTrieFailedSave(t, true, false)
	require.NoError(t, c.adb.RollbackFailure(), "a restored data trie is an ordinary save error")
	require.NoError(t, c.adb.RevertToSnapshot(c.snapshotOfFailed))
	require.Equal(t, c.original, c.values(t), "the restored trie holds the committed values")
	committed, err := c.laterSaveAndCommit(t)
	require.NoError(t, err)
	require.NotEqual(t, c.committedRoot, committed)
	require.Equal(t, c.original, c.values(t))
}

func TestQualSixSP221DataTrieRollbackFailureOrdinaryStoreUpstream(t *testing.T) {
	for _, restoreFails := range []bool{true, false} {
		c := qualSixDataTrieFailedSave(t, false, restoreFails)
		require.NoError(t, c.adb.RollbackFailure(), "a store of a node without DRWA retains nothing")
		require.NoError(t, c.adb.RevertToSnapshot(c.snapshotOfFailed))
		committed, err := c.laterSaveAndCommit(t)
		require.NoError(t, err, "upstream: the commit is not refused")
		require.NotEmpty(t, committed)
		got := c.values(t)
		if !restoreFails {
			require.Equal(t, c.original, got)
			continue
		}
		// The source witness of G16.H on upstream's path: exactly one of
		// the failed transaction's updates is now committed.
		changed := 0
		for i := range c.keys {
			if !bytes.Equal(c.original[i], got[i]) {
				changed++
			}
		}
		require.Equal(t, 1, changed, "upstream commits the unrestored update")
	}
}

// qualSixUnreadableRootTrie restores its updates but cannot report its root.
type qualSixUnreadableRootTrie struct {
	*qualSixFailingDataTrie
}

var errQualSixRootHash = errors.New("labelled data trie root hash failure")

func (d *qualSixUnreadableRootTrie) RootHash() ([]byte, error) {
	return nil, errQualSixRootHash
}

func TestQualSixSP221DataTrieUnverifiableRestoreAndRepeatedFailure(t *testing.T) {
	c := qualSixDataTrieFailedSave(t, true, true)
	first := c.adb.RollbackFailure()
	require.ErrorIs(t, first, state.ErrRollbackFailed)

	// A second failed update does not replace the first retained failure.
	account, err := c.adb.LoadAccount(c.address)
	require.NoError(t, err)
	user := account.(state.UserAccountHandler)
	user.SetDataTrie(&qualSixFailingDataTrie{DataTrie: user.DataTrie().(state.DataTrie), restoreFails: true})
	require.NoError(t, user.SaveKeyValue(c.keys[0], []byte("a2")))
	require.NoError(t, user.SaveKeyValue(c.keys[1], []byte("b2")))
	require.ErrorIs(t, c.adb.SaveAccount(user), errQualSixDataTrieUpdate)
	require.Same(t, first, c.adb.RollbackFailure())

	// A restored data trie whose root cannot be read is not shown restored.
	adb := integrationtests.CreateInMemoryShardAccountsDB()
	adb.EnforceRollbackFailure()
	address := bytes.Repeat([]byte{0x23}, 32)
	account, err = adb.LoadAccount(address)
	require.NoError(t, err)
	require.NoError(t, account.(state.UserAccountHandler).SaveKeyValue([]byte("k"), []byte("v0")))
	require.NoError(t, adb.SaveAccount(account))
	_, err = adb.Commit()
	require.NoError(t, err)
	account, err = adb.LoadAccount(address)
	require.NoError(t, err)
	user = account.(state.UserAccountHandler)
	user.SetDataTrie(&qualSixUnreadableRootTrie{&qualSixFailingDataTrie{DataTrie: user.DataTrie().(state.DataTrie)}})
	require.NoError(t, user.SaveKeyValue([]byte("k"), []byte("v1")))
	require.NoError(t, user.SaveKeyValue([]byte("l"), []byte("w1")))
	require.ErrorIs(t, adb.SaveAccount(user), errQualSixDataTrieUpdate)
	failure := adb.RollbackFailure()
	require.ErrorIs(t, failure, state.ErrRollbackFailed)
	require.ErrorIs(t, failure, errQualSixDataTrieUpdate)
	require.ErrorIs(t, failure, errQualSixRootHash)
}

// qualSixNoDataTrieAccount fails its data save before any data trie exists.
type qualSixNoDataTrieAccount struct {
	state.UserAccountHandler
}

func (a *qualSixNoDataTrieAccount) SaveDirtyData(common.Trie) ([]*stateChange.DataTrieChange, []core.TrieData, error) {
	return nil, nil, errQualSixDataTrieUpdate
}

func (a *qualSixNoDataTrieAccount) DataTrie() common.DataTrieHandler { return nil }

func (a *qualSixNoDataTrieAccount) GetCode() []byte { return nil }

func (a *qualSixNoDataTrieAccount) HasNewCode() bool { return false }

func TestQualSixSP221DataTrieFailureWithoutDataTrieStaysOrdinaryError(t *testing.T) {
	adb := integrationtests.CreateInMemoryShardAccountsDB()
	adb.EnforceRollbackFailure()
	account, err := adb.LoadAccount(bytes.Repeat([]byte{0x24}, 32))
	require.NoError(t, err)
	require.ErrorIs(t, adb.SaveAccount(&qualSixNoDataTrieAccount{account.(state.UserAccountHandler)}), errQualSixDataTrieUpdate)
	require.NoError(t, adb.RollbackFailure(), "nothing was applied to a data trie")
}
