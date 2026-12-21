package state

import (
	"bytes"
	"errors"
	"fmt"

	"github.com/multiversx/mx-chain-core-go/core"
	"github.com/multiversx/mx-chain-core-go/core/check"

	"github.com/multiversx/mx-chain-go/common"
)

// ErrRollbackFailed marks an account store whose journal revert failed. The
// store then holds mutations that were neither kept nor undone (Part A P-05).
var ErrRollbackFailed = errors.New("account state rollback failed")

// RollbackStatusHandler is the separate status of an account store's reverts.
// Callers of RevertToSnapshot keep their native result; the owner of the block
// reads this status and must not continue with or commit the store while it
// reports a failure. The status exists only on a store of a node that
// enforces DRWA (EnforceRollbackFailure); elsewhere it is always nil.
type RollbackStatusHandler interface {
	RollbackFailure() error
}

// EnforceRollbackFailure switches the store's rollback status on. A node that
// enforces DRWA calls it once for each store its block processor owns, at
// construction (Part A P-05). A store on which it was never called - every
// store of a node that does not enforce DRWA - retains nothing: a failed
// revert returns its native error to the caller and the store goes on as
// upstream's does, so RollbackFailure stays nil and no commit is refused.
func (adb *AccountsDB) EnforceRollbackFailure() {
	adb.mutOp.Lock()
	defer adb.mutOp.Unlock()

	adb.rollbackEnforced = true
}

// RollbackFailureEnforced reports the construction-time rollback policy.
// Block owners use it to select the DRWA-only native exclusion boundary.
func (adb *AccountsDB) RollbackFailureEnforced() bool {
	adb.mutOp.RLock()
	defer adb.mutOp.RUnlock()

	return adb.rollbackEnforced
}

// retainRollbackFailure keeps the first failed revert until the store is
// recreated from a committed root, on a store whose rollback status is
// switched on. It must be called under mutOp. A revert that failed because
// the storage is closing (a node shutting down) is retained like any other -
// the store must not commit a partly reverted state - but is not reported as
// a warning, as upstream does not report it.
func (adb *AccountsDB) retainRollbackFailure(err error) {
	if err == nil || !adb.rollbackEnforced || adb.rollbackFailure != nil {
		return
	}
	adb.rollbackFailure = fmt.Errorf("%w: %w", ErrRollbackFailed, err)
	if core.IsClosingError(err) {
		log.Debug("accountsDB.RevertToSnapshot failed while the storage is closing, commit is refused", "error", err.Error())
		return
	}
	log.Warn("accountsDB.RevertToSnapshot failed, commit is refused until the trie is recreated", "error", err.Error())
}

// RollbackFailure returns the retained failure of RevertToSnapshot, or nil.
// A successful RecreateTrie, including RevertToSnapshot(0), clears it.
func (adb *AccountsDB) RollbackFailure() error {
	adb.mutOp.RLock()
	defer adb.mutOp.RUnlock()

	return adb.rollbackFailure
}

// retainUnrestoredDataTrie runs, under the store's lock, when an account's
// data-trie update failed. Upstream rolls the applied updates back
// (trackableDataTrie.rollbackAppliedUpdates) and only logs a rollback error,
// so the data trie may keep updates that no journal entry records and that a
// later save would commit (B3c H G16.H). On a store of a node that enforces
// DRWA, a data trie whose root is not the account's last saved root is a
// failed rollback: it is retained, the commit is refused and only recreation
// from a committed root recovers (Part A P-05). A data trie restored to that
// root leaves the failed save an ordinary error. Elsewhere nothing changes.
func (adb *AccountsDB) retainUnrestoredDataTrie(account baseAccountHandler, saveErr error) {
	if !adb.rollbackEnforced || adb.rollbackFailure != nil {
		return
	}
	dataTrie := account.DataTrie()
	if check.IfNil(dataTrie) {
		return
	}
	expected := account.GetRootHash()
	if len(expected) == 0 {
		expected = common.EmptyTrieHash
	}
	current, err := dataTrie.RootHash()
	if err == nil && bytes.Equal(current, expected) {
		return
	}
	adb.retainRollbackFailure(fmt.Errorf("data trie of account %x not restored after a failed update: %w",
		account.AddressBytes(), errors.Join(saveErr, err)))
}
