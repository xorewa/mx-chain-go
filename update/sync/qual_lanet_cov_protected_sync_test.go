package sync

import (
	"errors"
	"math/big"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/multiversx/mx-chain-go/common"
	"github.com/multiversx/mx-chain-go/state"
	stateDisabled "github.com/multiversx/mx-chain-go/state/disabled"
	stateFactory "github.com/multiversx/mx-chain-go/state/factory"
	pruningDisabled "github.com/multiversx/mx-chain-go/state/storagePruningManager/disabled"
	"github.com/multiversx/mx-chain-go/testscommon"
	"github.com/multiversx/mx-chain-go/testscommon/enableEpochsHandlerMock"
	testStorage "github.com/multiversx/mx-chain-go/testscommon/storage"
	"github.com/multiversx/mx-chain-go/trie"
	"github.com/multiversx/mx-chain-go/update"
	"github.com/multiversx/mx-chain-go/update/genesis"
	"github.com/multiversx/mx-chain-go/update/mock"
)

// Lane T coverage (Contract §6): syncAccountsOfType's protected-child branch,
// syncAccountsDBs.go L159–165, uncovered on 7e8b824dd5.
//
// Expected behaviour, fixed before the test from the code and its row: when the
// active user AccountsDB carries a protected-child resolver (SP2-20), the tries
// published after a successful sync are the ones that active store recreates
// (RecreateAllTries resolves and verifies protected children, accountsDB.go
// L1679–1696), never the syncer's own GetSyncedTries. If the active store cannot
// recreate the synced root, the sync is an error and nothing is published.

type lanetCovProtectedStore struct {
	adb     *state.AccountsDB
	manager common.StorageManager
}

func lanetCovProtectedOpen(t *testing.T, locate error) *lanetCovProtectedStore {
	t.Helper()
	storageArgs := testStorage.GetStorageManagerArgs()
	manager, err := trie.NewTrieStorageManager(storageArgs)
	require.NoError(t, err)
	t.Cleanup(func() { _ = manager.Close() })
	flags := enableEpochsHandlerMock.NewEnableEpochsHandlerStub()
	main, err := trie.NewTrie(manager, storageArgs.Marshalizer, storageArgs.Hasher, flags, 5)
	require.NoError(t, err)
	collector := stateDisabled.NewDisabledStateAccessesCollector()
	accounts, err := stateFactory.NewAccountCreator(stateFactory.ArgsAccountCreator{Hasher: storageArgs.Hasher,
		Marshaller: storageArgs.Marshalizer, EnableEpochsHandler: flags, StateAccessesCollector: collector})
	require.NoError(t, err)
	adb, err := state.NewAccountsDB(state.ArgsAccountsDB{
		Trie: main, Hasher: storageArgs.Hasher, Marshaller: storageArgs.Marshalizer, AccountFactory: accounts,
		StoragePruningManager: pruningDisabled.NewDisabledStoragePruningManager(), AddressConverter: &testscommon.PubkeyConverterMock{},
		SnapshotsManager: stateDisabled.NewDisabledSnapshotsManager(), StateAccessesCollector: collector,
		ProtectedChildRoot: func(_, _, value []byte) ([]byte, error) { return value, nil },
		ProtectedChildCheckpoints: &state.ProtectedChildCheckpoints{
			Locate: func(common.RootHashHolder) ([]state.ProtectedChildLocator, error) {
				return nil, locate
			},
			Retained:    func() ([]common.RootHashHolder, error) { return nil, nil },
			ReadNode:    func([]byte, common.TrieStorageInteractor) ([]common.TrieNodeData, error) { return nil, nil },
			MaxLocators: 1, MaxCheckpoints: 1, MaxBytes: 1 << 20,
		},
	})
	require.NoError(t, err)
	require.NotNil(t, adb.ProtectedChildResolver(), "fixture: the active store is protected")
	return &lanetCovProtectedStore{adb: adb, manager: manager}
}

// lanetCovCommitOne writes one ordinary account into the store and returns the root.
func lanetCovCommitOne(t *testing.T, s *lanetCovProtectedStore) []byte {
	t.Helper()
	account, err := s.adb.LoadAccount([]byte("lanet-cov-sync-account-000000001"))
	require.NoError(t, err)
	require.NoError(t, account.(state.UserAccountHandler).AddToBalance(big.NewInt(1)))
	require.NoError(t, s.adb.SaveAccount(account))
	root, err := s.adb.Commit()
	require.NoError(t, err)
	return root
}

func TestQualLanetCovSyncAccountsOfTypeProtectedStore(t *testing.T) {
	const shard = uint32(0)
	id := genesis.CreateTrieIdentifier(shard, genesis.UserAccount)

	// The synced root: built in a separate source store, so the target cannot
	// recreate it before the syncer has run (tryRecreateTrie fails first).
	source := lanetCovProtectedOpen(t, nil)
	root := lanetCovCommitOne(t, source)

	t.Run("published tries come from the protected active store, not the syncer", func(t *testing.T) {
		target := lanetCovProtectedOpen(t, nil)
		_, err := target.adb.RecreateAllTries(root)
		require.Error(t, err, "fixture: the target does not hold the root before sync")
		syncCalls := 0
		h, err := NewSyncAccountsDBsHandler(ArgsNewSyncAccountsDBsHandler{
			AccountsDBsSyncers: &mock.AccountsDBSyncersStub{GetCalled: func(key string) (update.AccountsDBSyncer, error) {
				require.Equal(t, id, key)
				return &mock.AccountsDBSyncerStub{
					SyncAccountsCalled: func(got []byte, _ common.StorageMarker) error {
						syncCalls++
						require.Equal(t, root, got)
						// The syncer's effect: the root's nodes reach the target store.
						require.Equal(t, root, lanetCovCommitOne(t, target))
						return nil
					},
					GetSyncedTriesCalled: func() map[string]common.Trie {
						t.Fatal("a protected active store must not publish the syncer's tries")
						return nil
					},
				}, nil
			}},
			ActiveAccountsDBs: map[state.AccountsDbIdentifier]state.AccountsAdapter{state.UserAccountsState: target.adb},
		})
		require.NoError(t, err)

		require.NoError(t, h.syncAccountsOfType(genesis.UserAccount, state.UserAccountsState, shard, root))
		require.Equal(t, 1, syncCalls)
		got, ok := h.tries.getTrie(id)
		require.True(t, ok, "the recreated main trie is published under the trie identifier")
		gotRoot, err := got.RootHash()
		require.NoError(t, err)
		require.Equal(t, root, gotRoot)
	})

	t.Run("a root the protected store cannot recreate after sync is an error and publishes nothing", func(t *testing.T) {
		target := lanetCovProtectedOpen(t, nil)
		h, err := NewSyncAccountsDBsHandler(ArgsNewSyncAccountsDBsHandler{
			AccountsDBsSyncers: &mock.AccountsDBSyncersStub{GetCalled: func(string) (update.AccountsDBSyncer, error) {
				return &mock.AccountsDBSyncerStub{
					// The syncer reports success but the nodes never reach the store.
					SyncAccountsCalled: func([]byte, common.StorageMarker) error { return nil },
					GetSyncedTriesCalled: func() map[string]common.Trie {
						t.Fatal("a protected active store must not fall back to the syncer's tries")
						return nil
					},
				}, nil
			}},
			ActiveAccountsDBs: map[state.AccountsDbIdentifier]state.AccountsAdapter{state.UserAccountsState: target.adb},
		})
		require.NoError(t, err)

		err = h.syncAccountsOfType(genesis.UserAccount, state.UserAccountsState, shard, root)
		require.Error(t, err)
		_, ok := h.tries.getTrie(id)
		require.False(t, ok)
	})

	t.Run("a protected-child resolution failure after sync is returned and publishes nothing", func(t *testing.T) {
		locateErr := errors.New("lanet-cov: checkpoint locator unavailable")
		target := lanetCovProtectedOpen(t, locateErr)
		h, err := NewSyncAccountsDBsHandler(ArgsNewSyncAccountsDBsHandler{
			AccountsDBsSyncers: &mock.AccountsDBSyncersStub{GetCalled: func(string) (update.AccountsDBSyncer, error) {
				return &mock.AccountsDBSyncerStub{
					SyncAccountsCalled: func([]byte, common.StorageMarker) error {
						require.Equal(t, root, lanetCovCommitOne(t, target))
						return nil
					},
					GetSyncedTriesCalled: func() map[string]common.Trie {
						t.Fatal("a protected active store must not fall back to the syncer's tries")
						return nil
					},
				}, nil
			}},
			ActiveAccountsDBs: map[state.AccountsDbIdentifier]state.AccountsAdapter{state.UserAccountsState: target.adb},
		})
		require.NoError(t, err)

		require.ErrorIs(t, h.syncAccountsOfType(genesis.UserAccount, state.UserAccountsState, shard, root), locateErr)
		_, ok := h.tries.getTrie(id)
		require.False(t, ok)
	})
}
