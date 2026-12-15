package drwa

import (
	"bytes"
	"errors"
	"os"

	"github.com/syndtr/goleveldb/leveldb"
	"github.com/syndtr/goleveldb/leveldb/opt"
)

// InitialCarriedStore keeps unresolved native execution results outside the
// verifier heap. Each inserted result comes from one hash-authenticated,
// byte-metered selected header. Disk use follows that authenticated history,
// not an arbitrary result-count or anchor-lag cutoff. The store is temporary:
// restart replays retained native history and never accepts a partial read.
type InitialCarriedStore struct {
	db   *leveldb.DB
	path string
}

// NewInitialCarriedStore opens one private, bounded-cache work store for a
// complete INITIAL verification. Failure refuses INITIAL without publishing
// partial progress or accepting a different history.
func NewInitialCarriedStore() (*InitialCarriedStore, error) {
	path, err := os.MkdirTemp("", "drwa-initial-carried-")
	if err != nil {
		return nil, ErrFinalityImport
	}
	db, err := leveldb.OpenFile(path, &opt.Options{Strict: opt.StrictAll,
		BlockCacheCapacity: 1 << 20, WriteBuffer: 1 << 20, OpenFilesCacheCapacity: 10})
	if err != nil {
		_ = os.RemoveAll(path)
		return nil, ErrFinalityImport
	}
	return &InitialCarriedStore{db: db, path: path}, nil
}

// Put refuses a duplicate native result identity even when the first result
// was carried by a much later selected header.
func (s *InitialCarriedStore) Put(hash, raw []byte) error {
	if s == nil || s.db == nil || len(hash) == 0 || len(raw) == 0 {
		return ErrFinalityImport
	}
	present, err := s.db.Has(hash, nil)
	if err != nil || present || s.db.Put(bytes.Clone(hash), bytes.Clone(raw), nil) != nil {
		return ErrFinalityImport
	}
	return nil
}

func (s *InitialCarriedStore) Get(hash []byte) ([]byte, bool, error) {
	if s == nil || s.db == nil || len(hash) == 0 {
		return nil, false, ErrFinalityImport
	}
	raw, err := s.db.Get(hash, nil)
	if errors.Is(err, leveldb.ErrNotFound) {
		return nil, false, nil
	}
	if err != nil || len(raw) == 0 {
		return nil, false, ErrFinalityImport
	}
	return bytes.Clone(raw), true, nil
}

func (s *InitialCarriedStore) Delete(hash []byte) error {
	if s == nil || s.db == nil || len(hash) == 0 || s.db.Delete(hash, nil) != nil {
		return ErrFinalityImport
	}
	return nil
}

func (s *InitialCarriedStore) Empty() (bool, error) {
	if s == nil || s.db == nil {
		return false, ErrFinalityImport
	}
	iter := s.db.NewIterator(nil, nil)
	present := iter.First()
	err := iter.Error()
	iter.Release()
	if err != nil {
		return false, ErrFinalityImport
	}
	return !present, nil
}

func (s *InitialCarriedStore) Close() error {
	if s == nil || s.db == nil {
		return ErrFinalityImport
	}
	closeErr := s.db.Close()
	removeErr := os.RemoveAll(s.path)
	s.db = nil
	if closeErr != nil || removeErr != nil {
		return ErrFinalityImport
	}
	return nil
}
