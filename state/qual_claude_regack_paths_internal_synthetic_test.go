package state

import (
	"bytes"
	"errors"
	"testing"

	"github.com/multiversx/mx-chain-core-go/core"
	"github.com/multiversx/mx-chain-go/common"
	"github.com/multiversx/mx-chain-go/testscommon/hashingMocks"
	vmcommon "github.com/multiversx/mx-chain-vm-common-go"
	"github.com/stretchr/testify/require"
)

// Synthetic test only (Claude regack coverage, 254-R4). Fakes stand in for the
// trie and account services; nothing here is a registration application,
// proof or qualification evidence.

type claudeRegackSyntheticAccount struct {
	fresh19OrdinaryAccountObservation
	root []byte
}

func (a *claudeRegackSyntheticAccount) GetRootHash() []byte { return a.root }

type claudeRegackSyntheticDecoder struct{ fresh19OrdinaryReadDecoder }

func (d *claudeRegackSyntheticDecoder) Unmarshal(out interface{}, raw []byte) error {
	if _, ok := out.(*claudeRegackSyntheticAccount); !ok || string(raw) != "synthetic account bytes" {
		return errors.New("unexpected synthetic fixture")
	}
	return nil
}

func claudeRegackSyntheticDB(t *testing.T, userRoot []byte, child common.Trie) *AccountsDB {
	hasher := &hashingMocks.HasherMock{}
	return &AccountsDB{hasher: hasher, entries: []JournalEntry{nil},
		mainTrie: &fresh19UnavailableTrie{
			root: func() ([]byte, error) { return bytes.Repeat([]byte{1}, hasher.Size()), nil },
			proof: func(addr []byte) ([][]byte, []byte, error) {
				require.Equal(t, core.SystemAccountAddress, addr)
				return [][]byte{[]byte("synthetic account node")}, []byte("synthetic account bytes"), nil
			},
		},
		accountFactory: &fresh19RegistrationReadFactory{create: func([]byte) (vmcommon.AccountHandler, error) {
			return &claudeRegackSyntheticAccount{root: userRoot}, nil
		}},
		marshaller: &claudeRegackSyntheticDecoder{},
		dataTries:  &fresh19UnavailableChild{child: child},
	}
}

func TestQualClaudeRegackSyntheticPathRecordedFailuresRefuse(t *testing.T) {
	hasher := &hashingMocks.HasherMock{}
	key := append([]byte(common.DRWAAdminAppliedPrefix), make([]byte, hasher.Size())...)
	for _, tc := range []struct {
		name                string
		protected, rollback error
	}{
		{"protected commit failure", errors.New("synthetic protected commit failure"), nil},
		{"rollback failure", nil, errors.New("synthetic rollback failure")},
	} {
		t.Run(tc.name, func(t *testing.T) {
			db := &AccountsDB{hasher: hasher, entries: []JournalEntry{nil}, protectedCommitFailure: tc.protected, rollbackFailure: tc.rollback,
				mainTrie: &fresh19UnavailableTrie{
					root:  func() ([]byte, error) { t.Fatal("refused before any trie read"); return nil, nil },
					proof: func([]byte) ([][]byte, []byte, error) { t.Fatal("refused before any trie read"); return nil, nil, nil },
				}}
			root, ap, dp, err := db.ReadRegistrationApplicationPaths(key, 1024)
			require.ErrorIs(t, err, errRegistrationApplicationPaths)
			require.Nil(t, root)
			require.Nil(t, ap)
			require.Nil(t, dp)
		})
	}
	// Nil receiver and an empty pending journal refuse as well.
	_, _, _, err := (*AccountsDB)(nil).ReadRegistrationApplicationPaths(key, 1024)
	require.ErrorIs(t, err, errRegistrationApplicationPaths)
	_, _, _, err = (&AccountsDB{hasher: hasher}).ReadRegistrationApplicationPaths(key, 1024)
	require.ErrorIs(t, err, errRegistrationApplicationPaths)
}

func TestQualClaudeRegackSyntheticPathChildMismatchRefuses(t *testing.T) {
	hasher := &hashingMocks.HasherMock{}
	size := hasher.Size()
	key := append([]byte(common.DRWAAdminAppliedPrefix), make([]byte, size)...)
	userRoot := bytes.Repeat([]byte{2}, size)
	read := func(db *AccountsDB) {
		t.Helper()
		root, ap, dp, err := db.ReadRegistrationApplicationPaths(key, 1024)
		require.ErrorIs(t, err, errRegistrationApplicationPaths)
		require.Nil(t, root)
		require.Nil(t, ap)
		require.Nil(t, dp)
	}
	// The data-trie proof is requested at the item's physical key, in
	// upstream's order (state.RegistrationDataTrieProof, F6): the hashed key,
	// then the raw key. Each request is recorded in order.
	hashed := hasher.Compute(string(key))
	both := [][]byte{hashed, key}
	var requests [][]byte
	child := func(root []byte, value []byte, path [][]byte) *fresh19UnavailableTrie {
		return &fresh19UnavailableTrie{
			root: func() ([]byte, error) { return root, nil },
			proof: func(request []byte) ([][]byte, []byte, error) {
				requests = append(requests, bytes.Clone(request))
				return path, value, nil
			},
		}
	}
	// The dirty child root differs from the account's recorded root.
	read(claudeRegackSyntheticDB(t, userRoot, child(bytes.Repeat([]byte{3}, size), []byte("v"), [][]byte{[]byte("n")})))
	require.Empty(t, requests)
	// A child root of the wrong length.
	read(claudeRegackSyntheticDB(t, userRoot, child(userRoot[:size-1], []byte("v"), [][]byte{[]byte("n")})))
	require.Empty(t, requests)
	// The child has no value for the key at either physical key.
	read(claudeRegackSyntheticDB(t, userRoot, child(userRoot, nil, [][]byte{[]byte("n")})))
	require.Equal(t, both, requests)
	// The child returns a value but an empty path at either physical key.
	requests = nil
	read(claudeRegackSyntheticDB(t, userRoot, child(userRoot, []byte("v"), nil)))
	require.Equal(t, both, requests)
	// The child holds the item at both physical keys: not exactly one item.
	requests = nil
	read(claudeRegackSyntheticDB(t, userRoot, child(userRoot, []byte("v"), [][]byte{[]byte("n")})))
	require.Equal(t, both, requests)
	requests = nil
	// No dirty child for the system account.
	read(claudeRegackSyntheticDB(t, userRoot, nil))
	require.Empty(t, requests)
	// With matching roots and the item at exactly one physical key (hashed:
	// auto-balanced; raw: legacy) the synthetic paths are returned within
	// budget, and both physical keys were requested in order.
	for _, physical := range both {
		requests = nil
		holder := bytes.Clone(physical)
		db := claudeRegackSyntheticDB(t, userRoot, &fresh19UnavailableTrie{
			root: func() ([]byte, error) { return userRoot, nil },
			proof: func(request []byte) ([][]byte, []byte, error) {
				requests = append(requests, bytes.Clone(request))
				if !bytes.Equal(request, holder) {
					return nil, nil, nil
				}
				return [][]byte{[]byte("data node")}, []byte("v"), nil
			},
		})
		root, ap, dp, err := db.ReadRegistrationApplicationPaths(key, 1024)
		require.NoError(t, err)
		require.Equal(t, bytes.Repeat([]byte{1}, size), root)
		require.Equal(t, [][]byte{[]byte("synthetic account node")}, ap)
		require.Equal(t, [][]byte{[]byte("data node")}, dp)
		require.Equal(t, both, requests)
	}
	// A value without a path at the hashed key is not a held item: the item
	// at the raw key is the one physical key and its path is returned.
	requests = nil
	db := claudeRegackSyntheticDB(t, userRoot, &fresh19UnavailableTrie{
		root: func() ([]byte, error) { return userRoot, nil },
		proof: func(request []byte) ([][]byte, []byte, error) {
			requests = append(requests, bytes.Clone(request))
			if bytes.Equal(request, hashed) {
				return nil, []byte("v"), nil
			}
			return [][]byte{[]byte("raw data node")}, []byte("v"), nil
		},
	})
	_, _, dp, err := db.ReadRegistrationApplicationPaths(key, 1024)
	require.NoError(t, err)
	require.Equal(t, [][]byte{[]byte("raw data node")}, dp)
	require.Equal(t, both, requests)
}
