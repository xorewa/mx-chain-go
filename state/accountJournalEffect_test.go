package state_test

import (
	"bytes"
	"errors"
	"testing"

	"github.com/multiversx/mx-chain-go/common"
	"github.com/multiversx/mx-chain-go/common/holders"
	"github.com/multiversx/mx-chain-go/state"
	"github.com/multiversx/mx-chain-go/testscommon/storageManager"
	trieMock "github.com/multiversx/mx-chain-go/testscommon/trie"
	"github.com/stretchr/testify/require"
)

// The journal effect is a test-scoped presentation of ordinary account data.
// It never accesses the state store from its callbacks.
func TestAccountJournalEffectOrdinaryLifecycle(t *testing.T) {
	_, adb := getDefaultTrieAndAccountsDb()
	addr := bytes.Repeat([]byte{3}, 32)
	plain := bytes.Repeat([]byte{4}, 32)
	var updates []string
	invalidations := 0
	effect := func(label string) state.AccountJournalEffect {
		return state.AccountJournalEffect{
			Apply:      func() { updates = append(updates, "add "+label) },
			Revert:     func() { updates = append(updates, "remove "+label) },
			Invalidate: func() { invalidations++ },
		}
	}
	save := func(label string) {
		t.Helper()
		account, err := adb.LoadAccount(addr)
		require.NoError(t, err)
		require.NoError(t, account.(state.UserAccountHandler).SaveKeyValue([]byte("notes"), []byte(label)))
		require.NoError(t, adb.SaveAccountWithJournalEffect(account, effect(label)))
	}
	account, err := adb.LoadAccount(plain)
	require.NoError(t, err)
	require.NoError(t, adb.SaveAccount(account))
	base, err := adb.Commit()
	require.NoError(t, err)
	save("one")
	snapshot := adb.JournalLen()
	require.Positive(t, snapshot)
	save("two")
	require.Greater(t, adb.JournalLen(), snapshot)
	save("three")
	require.NoError(t, adb.RevertToSnapshot(snapshot))
	require.Equal(t, []string{"add one", "add two", "add three", "remove three", "remove two"}, updates)
	require.Equal(t, snapshot, adb.JournalLen())
	account, err = adb.GetExistingAccount(addr)
	require.NoError(t, err)
	value, _, err := account.(state.UserAccountHandler).RetrieveValue([]byte("notes"))
	require.NoError(t, err)
	require.Equal(t, []byte("one"), value)

	require.NoError(t, adb.RevertToSnapshot(0))
	require.Equal(t, "remove one", updates[len(updates)-1])
	root, err := adb.RootHash()
	require.NoError(t, err)
	require.Equal(t, base, root)
	require.Zero(t, adb.JournalLen())

	save("four")
	next, err := adb.Commit()
	require.NoError(t, err)
	require.NoError(t, adb.RevertToSnapshot(0))
	require.Equal(t, "add four", updates[len(updates)-1])
	save("five")
	require.NoError(t, adb.RecreateTrie(holders.NewDefaultRootHashesHolder(next)))
	require.Equal(t, "remove five", updates[len(updates)-1])
	require.Zero(t, invalidations)
}

func TestAccountJournalEffectOrdinaryValidation(t *testing.T) {
	_, adb := getDefaultTrieAndAccountsDb()
	account, err := adb.LoadAccount(bytes.Repeat([]byte{7}, 32))
	require.NoError(t, err)
	require.Error(t, adb.SaveAccountWithJournalEffect(account, state.AccountJournalEffect{}))
	require.Zero(t, adb.JournalLen())
	calls := 0
	effect := state.AccountJournalEffect{
		Apply:      func() { calls++ },
		Revert:     func() { calls++ },
		Invalidate: func() { calls++ },
	}
	require.Error(t, adb.SaveAccountWithJournalEffect(nil, effect))
	require.Zero(t, calls)
}

func TestAccountJournalEffectOrdinarySnapshotValidation(t *testing.T) {
	_, adb := getDefaultTrieAndAccountsDb()
	account, err := adb.LoadAccount(bytes.Repeat([]byte{8}, 32))
	require.NoError(t, err)
	var applied, reverted, invalidated int
	effect := state.AccountJournalEffect{
		Apply:      func() { applied++ },
		Revert:     func() { reverted++ },
		Invalidate: func() { invalidated++ },
	}
	require.NoError(t, adb.SaveAccountWithJournalEffect(account, effect))
	require.Equal(t, 1, applied)
	// An invalid ordinary snapshot is rejected and its presentation has
	// no claim of correspondence until restoration.
	require.ErrorIs(t, adb.RevertToSnapshot(-1), state.ErrSnapshotValueOutOfBounds)
	require.Equal(t, 1, invalidated)
	require.ErrorIs(t, adb.RevertToSnapshot(-1), state.ErrSnapshotValueOutOfBounds)
	require.Equal(t, 1, invalidated)
	require.NoError(t, adb.RevertToSnapshot(0))
	require.Equal(t, 1, reverted)
}

func TestAccountJournalEffectOrdinarySaveFailure(t *testing.T) {
	unavailable := errors.New("ordinary storage unavailable")
	adb := generateAccountDBFromTrie(&trieMock.TrieStub{
		GetCalled: func([]byte) ([]byte, uint32, error) { return nil, 0, unavailable },
		GetStorageManagerCalled: func() common.StorageManager {
			return &storageManager.StorageManagerStub{}
		},
	})
	account := generateAccount()
	calls := 0
	effect := state.AccountJournalEffect{
		Apply:      func() { calls++ },
		Revert:     func() { calls++ },
		Invalidate: func() { calls++ },
	}
	require.ErrorIs(t, adb.SaveAccountWithJournalEffect(account, effect), unavailable)
	require.Zero(t, calls)
	require.Zero(t, adb.JournalLen())
}

func TestAccountJournalEffectOrdinaryStorageUnavailable(t *testing.T) {
	for _, action := range []string{"commit", "recreate"} {
		t.Run(action, func(t *testing.T) {
			unavailable := errors.New("ordinary storage unavailable")
			stub := &trieMock.TrieStub{
				GetCalled:    func([]byte) ([]byte, uint32, error) { return nil, 0, nil },
				UpdateCalled: func([]byte, []byte) error { return nil },
				GetStorageManagerCalled: func() common.StorageManager {
					return &storageManager.StorageManagerStub{}
				},
				CommitCalled: func() error { return unavailable },
				RecreateCalled: func(common.RootHashHolder) (common.Trie, error) {
					return nil, unavailable
				},
			}
			adb := generateAccountDBFromTrie(stub)
			var applied, reverted, invalidated int
			effect := state.AccountJournalEffect{
				Apply:      func() { applied++ },
				Revert:     func() { reverted++ },
				Invalidate: func() { invalidated++ },
			}
			require.NoError(t, adb.SaveAccountWithJournalEffect(createUserAcc([]byte("ordinary-account")), effect))
			if action == "commit" {
				_, err := adb.Commit()
				require.ErrorIs(t, err, unavailable)
			} else {
				require.ErrorIs(t, adb.RecreateTrie(holders.NewDefaultRootHashesHolder([]byte("ordinary-root"))), unavailable)
			}
			require.Equal(t, 1, applied)
			require.Equal(t, 0, reverted)
			require.Equal(t, 1, invalidated)
		})
	}
}
