package state_test

import (
	"bytes"
	"math/big"
	"sync"
	"testing"

	"github.com/multiversx/mx-chain-core-go/hashing/blake2b"
	"github.com/multiversx/mx-chain-core-go/marshal"
	"github.com/stretchr/testify/require"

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
)

// The in-memory backing store records the epoch selector and native writes.
// It deliberately does not model physical epoch partitions or pruning.
type ordinaryEpochRecordingStore struct {
	*testscommon.SnapshotPruningStorerMock
	mu         sync.Mutex
	epoch      uint32
	selections []uint32
	written    map[uint32]map[string]bool
}

func (s *ordinaryEpochRecordingStore) SetEpochForPutOperation(epoch uint32) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.epoch = epoch
	s.selections = append(s.selections, epoch)
}

func (s *ordinaryEpochRecordingStore) Put(key, value []byte) error {
	err := s.SnapshotPruningStorerMock.Put(key, value)
	if err == nil {
		s.mu.Lock()
		defer s.mu.Unlock()
		if s.written[s.epoch] == nil {
			s.written[s.epoch] = make(map[string]bool)
		}
		s.written[s.epoch][string(key)] = true
	}
	return err
}

func (s *ordinaryEpochRecordingStore) checkWrites(t *testing.T, epoch uint32, roots ...[]byte) {
	t.Helper()
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, root := range roots {
		require.True(t, s.written[epoch][string(root)], "native root must have been written during selected epoch")
	}
}

func newOrdinaryEpochAccountDB(t *testing.T, store common.BaseStorer) *state.AccountsDB {
	t.Helper()
	hasher, codec := blake2b.NewBlake2b(), &marshal.GogoProtoMarshalizer{}
	flags := enableEpochsHandlerMock.NewEnableEpochsHandlerStub(common.AutoBalanceDataTriesFlag, common.FixDataTrieLeafValidationFlag)
	collector := &stateMock.StateAccessesCollectorStub{}
	args := storage.GetStorageManagerArgs()
	args.MainStorer, args.Hasher, args.Marshalizer = store, hasher, codec
	manager, err := trie.NewTrieStorageManager(args)
	require.NoError(t, err)
	main, err := trie.NewTrie(manager, codec, hasher, flags, 5)
	require.NoError(t, err)
	creator, err := factory.NewAccountCreator(factory.ArgsAccountCreator{
		Hasher: hasher, Marshaller: codec, EnableEpochsHandler: flags, StateAccessesCollector: collector,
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
		Trie: main, Hasher: hasher, Marshaller: codec, AccountFactory: creator,
		StoragePruningManager: disabled.NewDisabledStoragePruningManager(), AddressConverter: converter,
		SnapshotsManager: snapshots, StateAccessesCollector: collector,
	})
	require.NoError(t, err)
	t.Cleanup(func() { require.NoError(t, db.Close()) })
	return db
}

// The actual native account and child roots are committed in an ordinary
// selected epoch context; a subsequent normal commit uses the restored
// current selector. Both roots are read from local memory storage.
func TestQualF1OrdinaryNativeAccountEpochCommit(t *testing.T) {
	store := &ordinaryEpochRecordingStore{
		SnapshotPruningStorerMock: testscommon.NewSnapshotPruningStorerMock(),
		written:                   make(map[uint32]map[string]bool),
	}
	db := newOrdinaryEpochAccountDB(t, store)
	address := bytes.Repeat([]byte{0x74}, 32)
	key := []byte("notebook/title")
	account, err := db.LoadAccount(address)
	require.NoError(t, err)
	user := account.(state.UserAccountHandler)
	user.IncreaseNonce(1)
	require.NoError(t, user.SaveKeyValue(key, []byte("draft")))
	require.NoError(t, db.SaveAccount(user))
	firstChild := bytes.Clone(user.GetRootHash())
	const currentEpoch uint32 = 12
	const commitEpoch uint32 = 11
	firstRoot, err := db.CommitInEpoch(currentEpoch, commitEpoch)
	require.NoError(t, err)
	require.NotEmpty(t, firstRoot)
	require.Zero(t, db.JournalLen())
	store.checkWrites(t, commitEpoch, firstRoot, firstChild)
	store.mu.Lock()
	selected, active := append([]uint32(nil), store.selections...), store.epoch
	store.mu.Unlock()
	require.Equal(t, []uint32{commitEpoch, currentEpoch}, selected)
	require.Equal(t, currentEpoch, active)

	account, err = db.GetExistingAccount(address)
	require.NoError(t, err)
	user = account.(state.UserAccountHandler)
	user.IncreaseNonce(1)
	require.NoError(t, user.SaveKeyValue(key, []byte("published")))
	require.NoError(t, db.SaveAccount(user))
	secondChild := bytes.Clone(user.GetRootHash())
	secondRoot, err := db.Commit()
	require.NoError(t, err)
	require.NotEqual(t, firstRoot, secondRoot)
	require.NotEqual(t, firstChild, secondChild)
	store.checkWrites(t, currentEpoch, secondRoot, secondChild)

	for _, snapshot := range []struct {
		root, child []byte
		nonce       uint64
		value       string
	}{{firstRoot, firstChild, 1, "draft"}, {secondRoot, secondChild, 2, "published"}} {
		require.NoError(t, db.RecreateTrie(holders.NewDefaultRootHashesHolder(snapshot.root)))
		actual, err := db.GetExistingAccount(address)
		require.NoError(t, err)
		actualUser := actual.(state.UserAccountHandler)
		require.Equal(t, snapshot.nonce, actualUser.GetNonce())
		require.Equal(t, snapshot.child, actualUser.GetRootHash())
		got, _, err := actualUser.RetrieveValue(key)
		require.NoError(t, err)
		require.Equal(t, []byte(snapshot.value), got)
		require.Zero(t, db.JournalLen())
	}
}

// A source-backed ordinary metadata-only account record is decoded from an
// actual committed local trie, then imported using the native ordinary import
// method into a different local trie. No classified, protected, code or data
// child/state record is involved, and there is no external source.
func TestQualF1OrdinaryNativeMetadataAccountImport(t *testing.T) {
	sourceStore := &ordinaryAccountResourceStore{SnapshotPruningStorerMock: testscommon.NewSnapshotPruningStorerMock()}
	destStore := &ordinaryAccountResourceStore{SnapshotPruningStorerMock: testscommon.NewSnapshotPruningStorerMock()}
	source := newOrdinaryResourceAccountDB(t, sourceStore)
	destination := newOrdinaryResourceAccountDB(t, destStore)
	address := bytes.Repeat([]byte{0x75}, 32)
	account, err := source.LoadAccount(address)
	require.NoError(t, err)
	user := account.(state.UserAccountHandler)
	user.SetUserName([]byte("ordinary notebook record"))
	user.IncreaseNonce(9)
	require.NoError(t, user.AddToBalance(big.NewInt(31)))
	require.NoError(t, source.SaveAccount(user))
	sourceRoot, err := source.Commit()
	require.NoError(t, err)
	sourceTrie, err := source.GetTrie(sourceRoot)
	require.NoError(t, err)
	record, _, err := sourceTrie.Get(address)
	require.NoError(t, err)
	require.NotEmpty(t, record)
	decoded, err := source.GetAccountFromBytes(address, record)
	require.NoError(t, err)
	ordinary := decoded.(state.UserAccountHandler)
	require.Empty(t, ordinary.GetCodeHash())
	require.Empty(t, ordinary.GetRootHash())
	require.Equal(t, uint64(9), ordinary.GetNonce())
	require.Equal(t, big.NewInt(31), ordinary.GetBalance())

	require.NoError(t, destination.ImportAccount(ordinary))
	importedRoot, err := destination.Commit()
	require.NoError(t, err)
	require.Equal(t, sourceRoot, importedRoot, "same single ordinary record in independent local stores")
	require.NoError(t, destination.RecreateTrie(holders.NewDefaultRootHashesHolder(importedRoot)))
	destinationTrie, err := destination.GetTrie(importedRoot)
	require.NoError(t, err)
	importedRaw, _, err := destinationTrie.Get(address)
	require.NoError(t, err)
	require.Equal(t, record, importedRaw)
	imported, err := destination.GetExistingAccount(address)
	require.NoError(t, err)
	importedUser := imported.(state.UserAccountHandler)
	require.Equal(t, []byte("ordinary notebook record"), importedUser.GetUserName())
	require.Equal(t, uint64(9), importedUser.GetNonce())
	require.Equal(t, big.NewInt(31), importedUser.GetBalance())
	require.Empty(t, importedUser.GetRootHash())
	require.Empty(t, importedUser.GetCodeHash())

	// Ordinary deletion of this metadata-only fixture in the destination
	// doesn't alter the independently stored original.
	require.NoError(t, destination.RemoveAccount(address))
	emptyRoot, err := destination.Commit()
	require.NoError(t, err)
	require.NotEqual(t, importedRoot, emptyRoot)
	require.True(t, common.IsEmptyTrie(emptyRoot))
	_, err = destination.GetExistingAccount(address)
	require.ErrorIs(t, err, state.ErrAccNotFound)
	require.NoError(t, source.RecreateTrie(holders.NewDefaultRootHashesHolder(sourceRoot)))
	retained, err := source.GetExistingAccount(address)
	require.NoError(t, err)
	require.Equal(t, big.NewInt(31), retained.(state.UserAccountHandler).GetBalance())
	require.Zero(t, source.JournalLen())
	require.Zero(t, destination.JournalLen())
}
