package drwa

import (
	"bytes"
	"github.com/multiversx/mx-chain-core-go/hashing"
	"github.com/multiversx/mx-chain-core-go/hashing/blake2b"
	"github.com/multiversx/mx-chain-core-go/marshal"
	"github.com/multiversx/mx-chain-go/common"
	"github.com/multiversx/mx-chain-go/state"
	stateDisabled "github.com/multiversx/mx-chain-go/state/disabled"
	"github.com/multiversx/mx-chain-go/state/factory"
	pruningDisabled "github.com/multiversx/mx-chain-go/state/storagePruningManager/disabled"
	"github.com/multiversx/mx-chain-go/testscommon"
	"github.com/multiversx/mx-chain-go/testscommon/enableEpochsHandlerMock"
	"github.com/multiversx/mx-chain-go/testscommon/storageManager"
	"github.com/multiversx/mx-chain-go/trie"
	vmcommon "github.com/multiversx/mx-chain-vm-common-go"
	"github.com/stretchr/testify/require"
	"math/big"
	"testing"
)

// Shared native-account fixture for ordinary unit tests and retained qualification scenarios.
// Faults replace only specified native boundaries. All other account semantics
// are the real pinned AccountsDB over a real trie and a memory backing store.
type qualNativeStore struct {
	state.AccountsAdapter
	backing                                    *testscommon.MemDbMock
	revertErr, recreateErr, commitErr, saveErr error
	reverts, recreates, commits                int
	// afterSave, when set, sees each account after the real native save and
	// may return a fault for that save (nil keeps the save's result).
	afterSave func(vmcommon.AccountHandler) error
}

func (s *qualNativeStore) RevertToSnapshot(n int) error {
	s.reverts++
	if s.revertErr != nil {
		return s.revertErr
	}
	return s.AccountsAdapter.RevertToSnapshot(n)
}
func (s *qualNativeStore) RecreateTrie(root common.RootHashHolder) error {
	s.recreates++
	if s.recreateErr != nil {
		return s.recreateErr
	}
	return s.AccountsAdapter.RecreateTrie(root)
}
func (s *qualNativeStore) Commit() ([]byte, error) {
	s.commits++
	if s.commitErr != nil {
		return nil, s.commitErr
	}
	return s.AccountsAdapter.Commit()
}
func (s *qualNativeStore) SaveAccount(account vmcommon.AccountHandler) error {
	if err := s.AccountsAdapter.SaveAccount(account); err != nil {
		return err
	}
	if s.afterSave != nil {
		if err := s.afterSave(account); err != nil {
			return err
		}
	}
	return s.saveErr
}

// SaveAccountWithJournalEffect preserves the fixture's native save result and
// delegates the journal-bound projection to the same underlying store.
func (s *qualNativeStore) SaveAccountWithJournalEffect(account vmcommon.AccountHandler, effect state.AccountJournalEffect) error {
	if s.saveErr != nil || s.afterSave != nil {
		return s.SaveAccount(account)
	}
	return s.AccountsAdapter.(state.AccountJournalEffectWriter).SaveAccountWithJournalEffect(account, effect)
}

func qualContainmentArgs(t *testing.T, backing ...*testscommon.MemDbMock) (state.ArgsAccountsDB, *testscommon.MemDbMock) {
	t.Helper()
	db := testscommon.NewMemDbMock()
	require.LessOrEqual(t, len(backing), 1)
	if len(backing) == 1 {
		db = backing[0]
	}
	flags := enableEpochsHandlerMock.NewEnableEpochsHandlerStub()
	if geometry := s11GeometryFor(t); geometry != nil {
		if geometry.resources != nil {
			// Shipped source-era guard is active from epoch 1
			// (cmd/node/config/enableEpochs.toml). In both trie modes,
			// measure the native sorted dirty-key path, not legacy map order.
			flags.AddActiveFlags(common.FixDataTrieLeafValidationFlag)
			require.True(t, flags.IsFlagEnabled(common.FixDataTrieLeafValidationFlag))
		}
		if geometry.balanced {
			flags.AddActiveFlags(common.AutoBalanceDataTriesFlag)
		}
		require.Equal(t, geometry.balanced, flags.IsFlagEnabled(common.AutoBalanceDataTriesFlag))
		geometry.builds++
	}
	var mar marshal.Marshalizer = &marshal.GogoProtoMarshalizer{}
	var hash hashing.Hasher = blake2b.NewBlake2b()
	storage := &storageManager.StorageManagerStub{
		GetCalled: db.Get, GetFromCurrentEpochCalled: db.Get, PutCalled: db.Put,
		GetStateStatsHandlerCalled: db.GetStateStatsHandler, GetIdentifierCalled: db.GetIdentifier,
	}
	collector := stateDisabled.NewDisabledStateAccessesCollector()
	if geometry := s11GeometryFor(t); geometry != nil && geometry.resources != nil {
		r := geometry.resources
		r.backing(db)
		storage.GetCalled = func(key []byte) ([]byte, error) { return r.read(db, key) }
		storage.GetFromCurrentEpochCalled = storage.GetCalled
		storage.PutCalled = func(key, value []byte) error { return r.put(db, key, value) }
		mar = &s11MarshalObserver{mar, r}
		hash = &s11HashObserver{hash, r}
		collector = &s11AccessObserver{collector, r}
	}
	nativeTrie, err := trie.NewTrie(storage, mar, hash, flags, 5)
	require.NoError(t, err)
	var tr common.Trie = nativeTrie
	if geometry := s11GeometryFor(t); geometry != nil && geometry.resources != nil {
		tr = &s11TrieObserver{tr.(state.DataTrie), geometry.resources}
	}
	f, err := factory.NewAccountCreator(factory.ArgsAccountCreator{
		Hasher: hash, Marshaller: mar, EnableEpochsHandler: flags, StateAccessesCollector: collector,
	})
	require.NoError(t, err)
	return state.ArgsAccountsDB{
		Trie: tr, Hasher: hash, Marshaller: mar, AccountFactory: f,
		StateAccessesCollector: collector,
		StoragePruningManager:  pruningDisabled.NewDisabledStoragePruningManager(),
		SnapshotsManager:       stateDisabled.NewDisabledSnapshotsManager(),
		AddressConverter:       &testscommon.PubkeyConverterMock{},
	}, db
}

func qualContainmentStore(t *testing.T) *qualNativeStore {
	t.Helper()
	args, db := qualContainmentArgs(t)
	adb, err := state.NewAccountsDB(args)
	require.NoError(t, err)
	s := &qualNativeStore{AccountsAdapter: adb, backing: db}
	require.NoError(t, qualContainmentBalance(s, 100))
	_, err = adb.Commit()
	require.NoError(t, err)
	return s
}

var qualContainmentAddress = bytes.Repeat([]byte{1}, 32)

func qualContainmentBalance(s *qualNativeStore, balance int64) error {
	account, err := s.LoadAccount(qualContainmentAddress)
	if err != nil {
		return err
	}
	user := account.(state.UserAccountHandler)
	if err = user.AddToBalance(new(big.Int).Sub(big.NewInt(balance), user.GetBalance())); err != nil {
		return err
	}
	if err = user.SaveKeyValue([]byte("fixture/protocol-record"), []byte{byte(balance)}); err != nil {
		return err
	}
	return s.SaveAccount(user)
}

func qualAssertContainmentBalance(t *testing.T, s *qualNativeStore, balance int64) {
	t.Helper()
	a, err := s.GetExistingAccount(qualContainmentAddress)
	require.NoError(t, err)
	user := a.(state.UserAccountHandler)
	require.Equal(t, big.NewInt(balance), user.GetBalance())
	v, _, err := user.RetrieveValue([]byte("fixture/protocol-record"))
	require.NoError(t, err)
	require.Equal(t, []byte{byte(balance)}, v)
}
