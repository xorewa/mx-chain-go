package state_test

import (
	"bytes"
	"fmt"
	"sync/atomic"
	"testing"

	"github.com/multiversx/mx-chain-core-go/hashing/blake2b"
	"github.com/multiversx/mx-chain-core-go/marshal"
	"github.com/multiversx/mx-chain-go/common"
	"github.com/multiversx/mx-chain-go/common/holders"
	"github.com/multiversx/mx-chain-go/common/statistics"
	"github.com/multiversx/mx-chain-go/state"
	"github.com/multiversx/mx-chain-go/state/factory"
	"github.com/multiversx/mx-chain-go/state/iteratorChannelsProvider"
	"github.com/multiversx/mx-chain-go/state/lastSnapshotMarker"
	"github.com/multiversx/mx-chain-go/state/storagePruningManager/disabled"
	"github.com/multiversx/mx-chain-go/testscommon"
	"github.com/multiversx/mx-chain-go/testscommon/enableEpochsHandlerMock"
	stateMock "github.com/multiversx/mx-chain-go/testscommon/state"
	"github.com/multiversx/mx-chain-go/testscommon/storage"
	"github.com/multiversx/mx-chain-go/trie"
	"github.com/stretchr/testify/require"
)

type ordinaryAccountResourceStore struct {
	*testscommon.SnapshotPruningStorerMock
	gets, readBytes, puts, writtenBytes atomic.Uint64
}

func (s *ordinaryAccountResourceStore) Get(key []byte) ([]byte, error) {
	value, err := s.SnapshotPruningStorerMock.Get(key)
	s.gets.Add(1)
	if err == nil {
		s.readBytes.Add(uint64(len(value)))
	}
	return value, err
}

func (s *ordinaryAccountResourceStore) Put(key, value []byte) error {
	err := s.SnapshotPruningStorerMock.Put(key, value)
	s.puts.Add(1)
	if err == nil {
		s.writtenBytes.Add(uint64(len(value)))
	}
	return err
}

type ordinaryAccountStoreWork struct {
	Gets, ReadBytes, Puts, WrittenBytes uint64
}

func (s *ordinaryAccountResourceStore) observe() ordinaryAccountStoreWork {
	return ordinaryAccountStoreWork{s.gets.Swap(0), s.readBytes.Swap(0), s.puts.Swap(0), s.writtenBytes.Swap(0)}
}

// The ordinary fixture uses the native AccountsDB, account factory, trie,
// codec and hash implementation. The test-only storage is memory-backed,
// pruning/snapshot execution is not exercised and the account has no
// protected child, DRWA classification, token or candidate authority.
func newOrdinaryResourceAccountDB(t *testing.T, store *ordinaryAccountResourceStore) *state.AccountsDB {
	t.Helper()
	hasher := blake2b.NewBlake2b()
	codec := &marshal.GogoProtoMarshalizer{}
	epochs := &enableEpochsHandlerMock.EnableEpochsHandlerStub{}
	collector := &stateMock.StateAccessesCollectorStub{}
	args := storage.GetStorageManagerArgs()
	args.MainStorer, args.Hasher, args.Marshalizer = store, hasher, codec
	manager, err := trie.NewTrieStorageManager(args)
	require.NoError(t, err)
	tr, err := trie.NewTrie(manager, codec, hasher, epochs, 5)
	require.NoError(t, err)
	creator, err := factory.NewAccountCreator(factory.ArgsAccountCreator{
		Hasher: hasher, Marshaller: codec, EnableEpochsHandler: epochs, StateAccessesCollector: collector,
	})
	require.NoError(t, err)
	converter := &testscommon.PubkeyConverterMock{}
	snapshots, err := state.NewSnapshotsManager(state.ArgsNewSnapshotsManager{
		ProcessingMode: common.Normal, Marshaller: codec, AddressConverter: converter,
		ProcessStatusHandler: &testscommon.ProcessStatusHandlerStub{}, StateMetrics: &stateMock.StateMetricsStub{},
		AccountFactory: creator, ChannelsProvider: iteratorChannelsProvider.NewUserStateIteratorChannelsProvider(),
		LastSnapshotMarker: lastSnapshotMarker.NewLastSnapshotMarker(), StateStatsHandler: statistics.NewStateStatistics(),
	})
	require.NoError(t, err)
	db, err := state.NewAccountsDB(state.ArgsAccountsDB{
		Trie: tr, Hasher: hasher, Marshaller: codec, AccountFactory: creator,
		StoragePruningManager: disabled.NewDisabledStoragePruningManager(), AddressConverter: converter,
		SnapshotsManager: snapshots, StateAccessesCollector: collector,
	})
	require.NoError(t, err)
	t.Cleanup(func() { require.NoError(t, db.Close()) })
	return db
}

// Supplement the raw native trie measurements at the same three existing
// C01 proposal material widths with the ordinary account/data-trie and
// journal overhead. Payloads are ordinary repeated bytes, not CEB inputs.
// This is an in-process native component observation, not chain gas usage.
func TestQualSP279OrdinaryAccountResourceComponents(t *testing.T) {
	for _, width := range []int{191, 939, 1435} {
		t.Run(fmt.Sprintf("width_%d", width), func(t *testing.T) {
			store := &ordinaryAccountResourceStore{SnapshotPruningStorerMock: testscommon.NewSnapshotPruningStorerMock()}
			db := newOrdinaryResourceAccountDB(t, store)
			_ = store.observe()
			address := bytes.Repeat([]byte{0x42}, 32)
			account, err := db.LoadAccount(address)
			require.NoError(t, err)
			user := account.(state.UserAccountHandler)
			load := store.observe()
			originalJournal := db.JournalLen()

			key, payload := []byte("ordinary-resource"), bytes.Repeat([]byte{0x56}, width)
			require.NoError(t, user.SaveKeyValue(key, payload))
			stage := store.observe()
			require.NoError(t, db.SaveAccount(user))
			save := store.observe()
			saveJournal := db.JournalLen()
			require.Greater(t, saveJournal, originalJournal)
			dataRoot := bytes.Clone(user.GetRootHash())
			require.NotEmpty(t, dataRoot)

			mainRoot, err := db.Commit()
			require.NoError(t, err)
			commit := store.observe()
			require.Zero(t, db.JournalLen())
			require.NotEqual(t, mainRoot, dataRoot)
			require.Positive(t, commit.Puts)

			require.NoError(t, db.RecreateTrie(holders.NewDefaultRootHashesHolder(mainRoot)))
			reopen := store.observe()
			reloaded, err := db.GetExistingAccount(address)
			require.NoError(t, err)
			reload := store.observe()
			reloadedUser := reloaded.(state.UserAccountHandler)
			require.Equal(t, dataRoot, reloadedUser.GetRootHash())
			actual, depth, err := reloadedUser.RetrieveValue(key)
			require.NoError(t, err)
			require.Equal(t, payload, actual)
			read := store.observe()
			require.Zero(t, read.Puts)

			currentRoot, err := db.RootHash()
			require.NoError(t, err)
			require.Equal(t, mainRoot, currentRoot)
			require.Zero(t, db.JournalLen())
			t.Logf("ordinary account width=%d load=%+v stage=%+v save=%+v commit=%+v reopen=%+v reload=%+v read=%+v journal_after_save=%d read_depth=%d",
				width, load, stage, save, commit, reopen, reload, read, saveJournal, depth)
		})
	}
}
