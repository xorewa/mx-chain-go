package drwa

import (
	"testing"

	"github.com/multiversx/mx-chain-core-go/hashing"
	"github.com/multiversx/mx-chain-go/common"
	"github.com/stretchr/testify/require"
)

// SYNTHETIC R2 instrumentation. X54's authenticated selected-parent reader
// recreates a detached trie from its storage manager. The ordinary account
// meter sees live journal work, so this wrapper also counts the actual native
// trie nodes read on the same call. It does not change values or routing.
type x70BA024TrieWork struct {
	reads int
	bytes int
}

type x70BA024HashWork struct {
	calls int
	bytes int
}

type x70BA024Hasher struct {
	hashing.Hasher
	work *x70BA024HashWork
}

func (h *x70BA024Hasher) Compute(input string) []byte {
	h.work.calls++
	h.work.bytes += len(input)
	return h.Hasher.Compute(input)
}

type x70BA024Storage struct {
	common.StorageManager
	work *x70BA024TrieWork
}

func (s *x70BA024Storage) Get(key []byte) ([]byte, error) {
	value, err := s.StorageManager.Get(key)
	if err == nil {
		s.work.reads++
		s.work.bytes += len(value)
	}
	return value, err
}

func (s *x70BA024Storage) GetFromCurrentEpoch(key []byte) ([]byte, error) {
	value, err := s.StorageManager.GetFromCurrentEpoch(key)
	if err == nil {
		s.work.reads++
		s.work.bytes += len(value)
	}
	return value, err
}

type x70BA024Trie struct {
	common.Trie
	work *x70BA024TrieWork
}

func (tr *x70BA024Trie) GetStorageManager() common.StorageManager {
	return &x70BA024Storage{StorageManager: tr.Trie.GetStorageManager(), work: tr.work}
}

type x70BA024Accounts struct {
	*sp238Meter
	work *x70BA024TrieWork
}

func (a *x70BA024Accounts) GetTrie(root []byte) (common.Trie, error) {
	tr, err := a.sp238Meter.GetTrie(root)
	if err != nil || tr == nil {
		return tr, err
	}
	return &x70BA024Trie{Trie: tr, work: a.work}, nil
}

func x70BA024Meter(t *testing.T, store *qualNativeStore) (*sp238Meter, *x70BA024TrieWork, func()) {
	t.Helper()
	meter, restore := sp238AdminMeter(store)
	work := &x70BA024TrieWork{}
	store.AccountsAdapter = &x70BA024Accounts{sp238Meter: meter, work: work}
	return meter, work, restore
}

func x70BA024Measure(t *testing.T, meter *sp238Meter, trie *x70BA024TrieWork, run func() error) (sp238Work, x70BA024TrieWork) {
	t.Helper()
	*trie = x70BA024TrieWork{}
	work := meter.measure(t, run)
	require.GreaterOrEqual(t, trie.reads, 0)
	return work, *trie
}
