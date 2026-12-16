//go:build drwa_op02_qualification

package processing

import (
	"bytes"
	"crypto/sha256"
	"sort"
	"strings"
	"sync"

	"github.com/multiversx/mx-chain-go/storage"
)

// op02ColdProgress keeps only the product reader's non-authoritative resume
// state in memory. The saved DB remains read-only, including its original
// progress records, which the product reader still replays and checks.
type op02ColdProgress struct {
	storage.Storer
	mut      sync.Mutex
	entries  map[string][]byte
	removed  map[string]bool
	maxBytes int
}

func op02ProgressKey(key []byte) bool {
	k := string(key)
	return k == selectedMetaReplayKey || k == initialShardHistoryCursorKey ||
		k == initialNativeHistoryCursorKey ||
		strings.HasPrefix(k, initialNativeHistoryCursorKey+"/") ||
		strings.HasPrefix(k, initialShardPendingPrefix)
}

func (s *op02ColdProgress) Get(key []byte) ([]byte, error) {
	if !op02ProgressKey(key) {
		return s.Storer.Get(key)
	}
	s.mut.Lock()
	value, exists := s.entries[string(key)]
	removed := s.removed[string(key)]
	s.mut.Unlock()
	if removed {
		return nil, storage.ErrKeyNotFound
	}
	if exists {
		return bytes.Clone(value), nil
	}
	return s.Storer.Get(key)
}

func (s *op02ColdProgress) Put(key, value []byte) error {
	if !op02ProgressKey(key) || len(value) == 0 || len(value) > s.maxBytes {
		return errOP02ColdCopy
	}
	s.mut.Lock()
	defer s.mut.Unlock()
	used := len(key) + len(value)
	for oldKey, oldValue := range s.entries {
		if oldKey != string(key) {
			used += len(oldKey) + len(oldValue)
		}
	}
	if used > s.maxBytes {
		return errOP02ColdCopy
	}
	if s.entries == nil {
		s.entries = make(map[string][]byte)
	}
	if s.removed == nil {
		s.removed = make(map[string]bool)
	}
	s.entries[string(key)] = bytes.Clone(value)
	delete(s.removed, string(key))
	return nil
}

func (s *op02ColdProgress) Remove(key []byte) error {
	if !op02ProgressKey(key) {
		return errOP02ColdCopy
	}
	s.mut.Lock()
	defer s.mut.Unlock()
	if s.entries == nil {
		s.entries = make(map[string][]byte)
	}
	if s.removed == nil {
		s.removed = make(map[string]bool)
	}
	delete(s.entries, string(key))
	s.removed[string(key)] = true
	return nil
}

func (s *op02ColdProgress) Has(key []byte) error { _, err := s.Get(key); return err }

func (s *op02ColdProgress) digest() [32]byte {
	s.mut.Lock()
	defer s.mut.Unlock()
	keys := make([]string, 0, len(s.entries)+len(s.removed))
	for key := range s.entries {
		keys = append(keys, key)
	}
	for key := range s.removed {
		keys = append(keys, key)
	}
	sort.Strings(keys)
	h := sha256.New()
	for _, key := range keys {
		_, _ = h.Write([]byte(key))
		if s.removed[key] {
			_, _ = h.Write([]byte{0})
		} else {
			_, _ = h.Write([]byte{1})
			_, _ = h.Write(s.entries[key])
		}
	}
	var digest [32]byte
	copy(digest[:], h.Sum(nil))
	return digest
}

var _ storage.Storer = (*op02ColdProgress)(nil)
