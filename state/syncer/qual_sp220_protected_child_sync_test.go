package syncer_test

import (
	"bytes"
	"errors"
	"fmt"
	"testing"
	"time"

	"github.com/multiversx/mx-chain-core-go/core"
	"github.com/multiversx/mx-chain-core-go/core/throttler"
	"github.com/stretchr/testify/require"

	"github.com/multiversx/mx-chain-go/common"
	"github.com/multiversx/mx-chain-go/common/holders"
	"github.com/multiversx/mx-chain-go/state"
	stateDisabled "github.com/multiversx/mx-chain-go/state/disabled"
	"github.com/multiversx/mx-chain-go/state/factory"
	pruningDisabled "github.com/multiversx/mx-chain-go/state/storagePruningManager/disabled"
	"github.com/multiversx/mx-chain-go/state/syncer"
	"github.com/multiversx/mx-chain-go/testscommon"
	"github.com/multiversx/mx-chain-go/testscommon/cache"
	testStorage "github.com/multiversx/mx-chain-go/testscommon/storage"
	"github.com/multiversx/mx-chain-go/trie"
	"github.com/multiversx/mx-chain-go/trie/keyBuilder"
)

// SP2-20 / P20: state sync of a store that holds a protected child trie. The
// target is complete only when the child bound by the checkpoint's protected
// record is present and verified; any failure is an error and the target is
// not marked ready.

type sp220SyncStore struct {
	adb      *state.AccountsDB
	manager  common.StorageManager
	readNode error
}

var sp220SyncKey = []byte(core.ProtectedKeyPrefix + "DRWA@sp220/child-root")

func sp220SyncOpen(t *testing.T, record *[]byte) *sp220SyncStore {
	t.Helper()
	s := &sp220SyncStore{}
	base := getDefaultUserAccountsSyncerArgs()
	storageArgs := testStorage.GetStorageManagerArgs()
	storageArgs.Marshalizer, storageArgs.Hasher = base.Marshalizer, base.Hasher
	var err error
	s.manager, err = trie.NewTrieStorageManager(storageArgs)
	require.NoError(t, err)
	t.Cleanup(func() { _ = s.manager.Close() })
	main, err := trie.NewTrie(s.manager, base.Marshalizer, base.Hasher, base.EnableEpochsHandler, 5)
	require.NoError(t, err)
	collector := stateDisabled.NewDisabledStateAccessesCollector()
	accountFactory, err := factory.NewAccountCreator(factory.ArgsAccountCreator{Hasher: base.Hasher, Marshaller: base.Marshalizer,
		EnableEpochsHandler: base.EnableEpochsHandler, StateAccessesCollector: collector})
	require.NoError(t, err)
	s.adb, err = state.NewAccountsDB(state.ArgsAccountsDB{
		Trie: main, Hasher: base.Hasher, Marshaller: base.Marshalizer, AccountFactory: accountFactory,
		StoragePruningManager: pruningDisabled.NewDisabledStoragePruningManager(), AddressConverter: &testscommon.PubkeyConverterMock{},
		SnapshotsManager: stateDisabled.NewDisabledSnapshotsManager(), StateAccessesCollector: collector,
		ProtectedChildRoot: func(_, _, value []byte) ([]byte, error) {
			if len(value) != base.Hasher.Size() {
				return nil, errors.New("record without a child root")
			}
			return value, nil
		},
		ProtectedChildCheckpoints: &state.ProtectedChildCheckpoints{
			Locate: func(common.RootHashHolder) ([]state.ProtectedChildLocator, error) {
				return []state.ProtectedChildLocator{{Address: bytes.Clone(core.SystemAccountAddress), Key: sp220SyncKey, Record: *record}}, nil
			},
			Retained: func() ([]common.RootHashHolder, error) { return nil, nil },
			ReadNode: func(hash []byte, db common.TrieStorageInteractor) ([]common.TrieNodeData, error) {
				if s.readNode != nil {
					return nil, s.readNode
				}
				return trie.GetNodeDataFromHash(hash, keyBuilder.NewKeyBuilder(), db, base.Marshalizer, base.Hasher)
			},
			MaxLocators: 1, MaxCheckpoints: 1, MaxBytes: 1 << 20,
		},
	})
	require.NoError(t, err)
	return s
}

func sp220SyncRun(t *testing.T, target, source *sp220SyncStore, withheld []byte, root []byte, recovery bool) (bool, error) {
	t.Helper()
	args := getDefaultUserAccountsSyncerArgs()
	args.TrieStorageManager = target.manager
	args.Timeout = time.Second
	args.MaxTrieLevelInMemory = 5
	args.Throttler, _ = throttler.NewNumGoRoutinesThrottler(2)
	args.AddressPubKeyConverter = &testscommon.PubkeyConverterMock{}
	cacher := cache.NewCacherMock()
	args.Cacher = cacher
	serve := func(hashes [][]byte) {
		for _, hash := range hashes {
			if bytes.Equal(hash, withheld) {
				continue
			}
			value, err := source.manager.Get(hash)
			if err != nil {
				continue
			}
			node, err := trie.NewInterceptedTrieNode(value, args.Hasher)
			require.NoError(t, err)
			cacher.Put(hash, node, len(value))
		}
	}
	args.RequestHandler = &testscommon.RequestHandlerStub{
		RequestTrieNodesCalled:         func(_ uint32, hashes [][]byte, _ string) { serve(hashes) },
		RequestTrieNodesForEpochCalled: func(_ uint32, hashes [][]byte, _ string, _ uint32) { serve(hashes) },
	}
	args.ProtectedChildren = target.adb.ProtectedChildResolver()
	accountsSyncer, err := syncer.NewUserAccountsSyncer(args)
	require.NoError(t, err)
	marker := &qualA19ReadinessMarker{}
	if recovery {
		err = accountsSyncer.SyncAccountsWithDiskCheck(root, marker, 0)
	} else {
		err = accountsSyncer.SyncAccounts(root, marker)
	}
	return marker.marked, err
}

func TestQualSP220SyncCarriesProtectedChild(t *testing.T) {
	record := bytes.Clone(common.EmptyTrieHash)
	source := sp220SyncOpen(t, &record)
	account, err := source.adb.LoadAccount(core.SystemAccountAddress)
	require.NoError(t, err)
	user := account.(state.UserAccountHandler)
	require.NoError(t, user.SaveKeyValue([]byte("ordinary-existing-leaf"), []byte("untouched")))
	require.NoError(t, user.SaveKeyValue(sp220SyncKey, record))
	require.NoError(t, source.adb.SaveAccount(account))
	_, err = source.adb.Commit()
	require.NoError(t, err)
	keys := make([][]byte, 40)
	updates := make([]core.TrieData, len(keys))
	for i := range keys {
		keys[i] = []byte(fmt.Sprintf("nonce-%03d", i))
		updates[i] = core.TrieData{Key: keys[i], Value: []byte(fmt.Sprintf("issued=%d", i)), Version: core.NotSpecified}
	}
	record, err = source.adb.StageDerivedProtectedChildTrie(core.SystemAccountAddress, sp220SyncKey, record, keys,
		func([]core.TrieData) ([]core.TrieData, error) { return updates, nil },
		func(root []byte) ([]byte, error) { return root, nil })
	require.NoError(t, err)
	root, err := source.adb.Commit()
	require.NoError(t, err)
	childRoot := bytes.Clone(record)

	read := func(store *sp220SyncStore) ([]core.TrieData, error) {
		if recreateErr := store.adb.RecreateTrie(holders.NewDefaultRootHashesHolder(root)); recreateErr != nil {
			return nil, recreateErr
		}
		return store.adb.ReadProtectedChildLeaves(core.SystemAccountAddress, sp220SyncKey, record, keys)
	}
	expected, err := read(source)
	require.NoError(t, err)

	t.Run("source without the child", func(t *testing.T) {
		target := sp220SyncOpen(t, &record)
		marked, syncErr := sp220SyncRun(t, target, source, childRoot, root, false)
		require.Error(t, syncErr)
		require.False(t, marked)
		_, readErr := read(target)
		require.Error(t, readErr, "a missing child is an error, not an empty child")
	})
	t.Run("child cannot be verified", func(t *testing.T) {
		target := sp220SyncOpen(t, &record)
		target.readNode = errors.New("node decoder unavailable")
		marked, syncErr := sp220SyncRun(t, target, source, nil, root, false)
		require.ErrorIs(t, syncErr, target.readNode)
		require.False(t, marked)
	})
	target := sp220SyncOpen(t, &record)
	t.Run("complete", func(t *testing.T) {
		marked, syncErr := sp220SyncRun(t, target, source, nil, root, false)
		require.NoError(t, syncErr)
		require.True(t, marked)
		actual, readErr := read(target)
		require.NoError(t, readErr)
		require.Equal(t, expected, actual)
	})
	t.Run("lost child node is reported", func(t *testing.T) {
		// The repair itself runs on the multi-epoch store in
		// integrationTests/state/stateTrie (TestQualSP220ProtectedStateRestartAndRecovery).
		require.NoError(t, target.manager.Remove(childRoot))
		_, readErr := read(target)
		require.Error(t, readErr)
		marked, syncErr := sp220SyncRun(t, target, source, childRoot, root, true)
		require.Error(t, syncErr)
		require.False(t, marked)
	})
}
