package state_test

import (
	"bytes"
	"errors"
	"math/big"
	"reflect"
	"slices"
	"testing"

	"github.com/multiversx/mx-chain-core-go/core"
	vmcommon "github.com/multiversx/mx-chain-vm-common-go"
	"github.com/multiversx/mx-chain-vm-common-go/builtInFunctions"
	"github.com/stretchr/testify/require"

	"github.com/multiversx/mx-chain-go/common"
	"github.com/multiversx/mx-chain-go/common/holders"
	"github.com/multiversx/mx-chain-go/state"
	"github.com/multiversx/mx-chain-go/state/factory"
	"github.com/multiversx/mx-chain-go/testscommon"
	"github.com/multiversx/mx-chain-go/testscommon/enableEpochsHandlerMock"
	testStorage "github.com/multiversx/mx-chain-go/testscommon/storage"
	"github.com/multiversx/mx-chain-go/trie"
)

// SP2-20 / P20 (Part A L6372-6375, L1005-1015; Plan L579; INV-0). Go-native
// fuzz target over the native account-data migration (the pinned
// MigrateDataTrie built-in and the account's MigrateDataTrieLeaves) of
// accounts in a real store. The system account holds protected DRWA records,
// one of which binds a protected child trie, next to user-selected ordinary
// keys. An identical store without DRWA records is migrated the same way.
//
// Properties:
//  1. every protected record keeps its exact bytes, and the child root it
//     binds, the child leaves and the child's reachability from the
//     committed checkpoint are unchanged, for any gas (partial migration
//     included) and after commit and reopen at the new root;
//  2. ordinary keys keep their values on both stores, and an account
//     without DRWA records migrates with the same output, gas, error and
//     data root as on the store that has none.

const fuzzSP220MigrationDomain = core.ProtectedKeyPrefix + "DRWA@"

type fuzzSP220MigrationStore struct {
	db        *state.AccountsDB
	flags     *enableEpochsHandlerMock.EnableEpochsHandlerStub
	open      func() *state.AccountsDB
	records   map[string][]byte
	childKey  []byte
	childRoot []byte
	childLeaf core.TrieData
}

var (
	fuzzSP220ChildRecord = []byte(fuzzSP220MigrationDomain + "fuzz/child-root")
	fuzzSP220Ordinary    = bytes.Repeat([]byte{1}, 32)
)

func fuzzSP220OpenMigrationStore(t *testing.T, protected bool, ordinary []core.TrieData, childLeaf core.TrieData) *fuzzSP220MigrationStore {
	t.Helper()
	s := &fuzzSP220MigrationStore{flags: &enableEpochsHandlerMock.EnableEpochsHandlerStub{}, records: map[string][]byte{}, childLeaf: childLeaf}
	args := createMockAccountsDBArgs()
	storageArgs := testStorage.GetStorageManagerArgs()
	storageArgs.MainStorer, storageArgs.Marshalizer, storageArgs.Hasher = testscommon.NewSnapshotPruningStorerMock(), args.Marshaller, args.Hasher
	storage, err := trie.NewTrieStorageManager(storageArgs)
	require.NoError(t, err)
	decode := func(address, key, record []byte) ([]byte, error) {
		if !bytes.Equal(address, core.SystemAccountAddress) || !bytes.Equal(key, fuzzSP220ChildRecord) || len(record) != args.Hasher.Size() {
			return nil, errors.New("not a child-binding record")
		}
		return record, nil
	}
	s.open = func() *state.AccountsDB {
		tr, openErr := trie.NewTrie(storage, args.Marshaller, args.Hasher, s.flags, 5)
		require.NoError(t, openErr)
		open := args
		open.Trie = tr
		open.AccountFactory, openErr = factory.NewAccountCreator(factory.ArgsAccountCreator{
			Hasher: args.Hasher, Marshaller: args.Marshaller, EnableEpochsHandler: s.flags,
			StateAccessesCollector: args.StateAccessesCollector,
		})
		require.NoError(t, openErr)
		open.ProtectedChildRoot = decode
		db, openErr := state.NewAccountsDB(open)
		require.NoError(t, openErr)
		return db
	}
	s.db = s.open()
	t.Cleanup(func() { _ = storage.Close() })

	for _, address := range [][]byte{core.SystemAccountAddress, fuzzSP220Ordinary} {
		loaded, loadErr := s.db.LoadAccount(address)
		require.NoError(t, loadErr)
		account := loaded.(state.UserAccountHandler)
		require.NoError(t, account.SaveKeyValue([]byte("ordinary-existing-leaf"), []byte("untouched")))
		for _, item := range ordinary {
			require.NoError(t, account.SaveKeyValue(item.Key, item.Value))
		}
		if protected && bytes.Equal(address, core.SystemAccountAddress) {
			s.records[fuzzSP220MigrationDomain+"membership@TOKEN-000001"] = []byte{1}
			s.records[fuzzSP220MigrationDomain+"membershipIndex@count"] = []byte{0, 0, 0, 0, 0, 0, 0, 1}
			s.records[fuzzSP220MigrationDomain+"supply@TOKEN-000001"] = []byte("protocol-owned supply record")
			for key, value := range s.records {
				require.NoError(t, account.SaveKeyValue([]byte(key), value))
			}
			require.NoError(t, account.SaveKeyValue(fuzzSP220ChildRecord, common.EmptyTrieHash))
		}
		require.NoError(t, s.db.SaveAccount(account))
	}
	_, err = s.db.Commit()
	require.NoError(t, err)
	if protected {
		s.childRoot, err = s.db.StageDerivedProtectedChildTrie(core.SystemAccountAddress, fuzzSP220ChildRecord, common.EmptyTrieHash,
			[][]byte{childLeaf.Key},
			func([]core.TrieData) ([]core.TrieData, error) { return []core.TrieData{childLeaf}, nil },
			func(root []byte) ([]byte, error) { return root, nil })
		require.NoError(t, err)
		s.records[string(fuzzSP220ChildRecord)] = bytes.Clone(s.childRoot)
		_, err = s.db.Commit()
		require.NoError(t, err)
	}
	return s
}

func fuzzSP220Value(t *testing.T, db *state.AccountsDB, address, key []byte) []byte {
	t.Helper()
	loaded, err := db.GetExistingAccount(address)
	require.NoError(t, err)
	value, _, err := loaded.(state.UserAccountHandler).RetrieveValue(key)
	require.NoError(t, err)
	return bytes.Clone(value)
}

func (s *fuzzSP220MigrationStore) requireProtected(t *testing.T, db *state.AccountsDB) {
	t.Helper()
	for key, record := range s.records {
		require.Equal(t, record, fuzzSP220Value(t, db, core.SystemAccountAddress, []byte(key)), key)
	}
	leaves, err := db.ReadProtectedChildLeaves(core.SystemAccountAddress, fuzzSP220ChildRecord, s.childRoot, [][]byte{s.childLeaf.Key})
	require.NoError(t, err)
	require.Len(t, leaves, 1)
	require.Equal(t, s.childLeaf.Value, leaves[0].Value)
}

func (s *fuzzSP220MigrationStore) migrate(t *testing.T, address []byte, gas uint64) (*vmcommon.VMOutput, error) {
	t.Helper()
	function, err := builtInFunctions.NewMigrateDataTrieFunc(vmcommon.BuiltInCost{TrieLoadPerNode: 1, TrieStorePerNode: 1}, s.flags, s.db)
	require.NoError(t, err)
	loaded, err := s.db.LoadAccount(address)
	require.NoError(t, err)
	output, callErr := function.ProcessBuiltinFunction(nil, loaded.(vmcommon.UserAccountHandler), &vmcommon.ContractCallInput{
		VMInput: vmcommon.VMInput{CallerAddr: bytes.Clone(address), CallValue: big.NewInt(0), GasProvided: gas}, RecipientAddr: bytes.Clone(address)})
	if callErr == nil {
		require.NoError(t, s.db.SaveAccount(loaded))
	}
	return output, callErr
}

func FuzzSP220ProtectedStateAccountDataMigration(f *testing.F) {
	for _, seed := range []struct {
		first, firstValue, second, secondValue, child, childValue string
		gas                                                       uint32
		rounds, target                                            uint8
	}{
		{"user-key", "user value", "", "", "nonce-1", "issued=5/live=0", 1000000, 1, 0},
		{"user-key", "user value", "other", "v", "nonce-1", "issued=5/live=0", 1000000, 1, 1},
		{"DRWA@membership@TOKEN-000001", "look-alike", "ELRON", "short look-alike", "k", "v", 1000000, 2, 0},
		{"a", "b", "c", "d", "leaf", "value", 0, 1, 0},
		{"a", "b", "c", "d", "leaf", "value", 3, 3, 0},
		{"a", "b", "c", "d", "leaf", "value", 7, 4, 2},
		{"", "", "", "", "leaf", "value", 20, 2, 1},
	} {
		f.Add([]byte(seed.first), []byte(seed.firstValue), []byte(seed.second), []byte(seed.secondValue),
			[]byte(seed.child), []byte(seed.childValue), seed.gas, seed.rounds, seed.target)
	}
	f.Fuzz(func(t *testing.T, first, firstValue, second, secondValue, child, childValue []byte, gas uint32, rounds, target uint8) {
		// The fuzz engine hands over slices of one shared buffer. The native
		// trackable data trie appends its identifier to the caller's key slice
		// (upstream trackableDataTrie.go, getKeyValue), which would overwrite the
		// neighbouring arguments in place. Detach every argument first.
		first = slices.Clip(bytes.Clone(first))
		firstValue = slices.Clip(bytes.Clone(firstValue))
		second = slices.Clip(bytes.Clone(second))
		secondValue = slices.Clip(bytes.Clone(secondValue))
		child = slices.Clip(bytes.Clone(child))
		childValue = slices.Clip(bytes.Clone(childValue))
		if len(first) > 96 || len(second) > 96 || len(firstValue) > 256 || len(secondValue) > 256 ||
			len(child) == 0 || len(child) > 64 || len(childValue) == 0 || len(childValue) > 256 {
			t.Skip()
		}
		var ordinary []core.TrieData
		for _, item := range []core.TrieData{{Key: first, Value: firstValue}, {Key: second, Value: secondValue}} {
			// User-selected keys only: the native write paths refuse the rest.
			if len(item.Key) == 0 || len(item.Value) == 0 || !vmcommon.IsAllowedToSaveUnderKey(item.Key) {
				continue
			}
			ordinary = append(ordinary, item)
		}
		leaf := core.TrieData{Key: child, Value: childValue, Version: core.NotSpecified}
		with := fuzzSP220OpenMigrationStore(t, true, ordinary, leaf)
		without := fuzzSP220OpenMigrationStore(t, false, ordinary, leaf)
		with.requireProtected(t, with.db)
		checkpoint, err := with.db.RootHash()
		require.NoError(t, err)

		with.flags.AddActiveFlags(common.AutoBalanceDataTriesFlag)
		without.flags.AddActiveFlags(common.AutoBalanceDataTriesFlag)
		addresses := [][]byte{core.SystemAccountAddress, fuzzSP220Ordinary}
		if target%3 == 2 {
			family := bytes.Clone(core.SystemAccountAddress)
			family[31] = 0
			addresses = append(addresses, family)
		}
		for round := uint8(0); round <= rounds%5; round++ {
			address := addresses[int(target+round)%len(addresses)]
			output, callErr := with.migrate(t, address, uint64(gas))
			expected, expectedErr := without.migrate(t, address, uint64(gas))
			require.Equal(t, expectedErr, callErr)
			if bytes.Equal(address, fuzzSP220Ordinary) {
				// Property 2 for an account without DRWA records. A call on
				// another address of the system family migrates the system
				// account itself (native rule), whose leaf count differs.
				require.True(t, reflect.DeepEqual(expected, output), "same native output and gas")
			}
			// Property 1 holds mid-block, before any commit.
			with.requireProtected(t, with.db)
		}
		root, err := with.db.Commit()
		require.NoError(t, err)
		_, err = without.db.Commit()
		require.NoError(t, err)

		with.requireProtected(t, with.db)
		for _, address := range addresses[:2] {
			require.Equal(t, []byte("untouched"), fuzzSP220Value(t, with.db, address, []byte("ordinary-existing-leaf")))
			for _, item := range ordinary {
				require.Equal(t, fuzzSP220Value(t, without.db, address, item.Key), fuzzSP220Value(t, with.db, address, item.Key))
			}
		}
		for _, item := range ordinary {
			if !bytes.Equal(item.Key, first) || bytes.Equal(first, second) {
				continue
			}
			require.Equal(t, firstValue, fuzzSP220Value(t, with.db, fuzzSP220Ordinary, first))
		}
		plainWith, err := with.db.GetExistingAccount(fuzzSP220Ordinary)
		require.NoError(t, err)
		plainWithout, err := without.db.GetExistingAccount(fuzzSP220Ordinary)
		require.NoError(t, err)
		require.Equal(t, plainWithout.(state.UserAccountHandler).GetRootHash(), plainWith.(state.UserAccountHandler).GetRootHash(),
			"an account without DRWA records has the upstream data root after migration")

		// A second handle on the same storage reads the same substate at the new
		// root, and still at the retained pre-migration root.
		reopened := with.open()
		require.NoError(t, reopened.RecreateTrie(holders.NewDefaultRootHashesHolder(root)))
		with.requireProtected(t, reopened)
		require.NoError(t, reopened.RecreateTrie(holders.NewDefaultRootHashesHolder(checkpoint)))
		with.requireProtected(t, reopened)
	})
}
