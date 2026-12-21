package drwa

import (
	"bytes"
	"errors"
	"os"

	"github.com/multiversx/mx-chain-go/vm"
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

// initialCarriedSpillFault is every fault of this store except a duplicate
// result identity (Put). The directory, the database and its records exist
// only on this node, for one verification, and hold only what this node
// wrote: a failed create, open, read, write, iteration or close, an empty
// stored record, an absent store or an empty key is this node's own
// (node-local, error class rules r1 §1.4), never a fact of the chain.
// ErrFinalityImport is kept for errors.Is.
func initialCarriedSpillFault(kind string, cause error) error {
	return vm.DRWALocalRecordFault("initial carried spill "+kind, ErrFinalityImport, cause)
}

// NewInitialCarriedStore opens one private, bounded-cache work store for a
// complete INITIAL verification. Failure refuses INITIAL on this node
// (node-local) without publishing partial progress or accepting a different
// history.
func NewInitialCarriedStore() (*InitialCarriedStore, error) {
	path, err := os.MkdirTemp("", "drwa-initial-carried-")
	if err != nil {
		return nil, initialCarriedSpillFault("create", err)
	}
	db, err := leveldb.OpenFile(path, &opt.Options{Strict: opt.StrictAll,
		BlockCacheCapacity: 1 << 20, WriteBuffer: 1 << 20, OpenFilesCacheCapacity: 10})
	if err != nil {
		_ = os.RemoveAll(path)
		return nil, initialCarriedSpillFault("open", err)
	}
	return &InitialCarriedStore{db: db, path: path}, nil
}

// Put refuses a duplicate native result identity even when the first result
// was carried by a much later selected header. The duplicate is decided by
// the authenticated selected headers alone (deterministic); a store fault is
// this node's own.
func (s *InitialCarriedStore) Put(hash, raw []byte) error {
	if s == nil || s.db == nil || len(hash) == 0 || len(raw) == 0 {
		return initialCarriedSpillFault("put", nil)
	}
	present, err := s.db.Has(hash, nil)
	if err != nil {
		return initialCarriedSpillFault("has", err)
	}
	if present {
		return ErrFinalityImport
	}
	if err = s.db.Put(bytes.Clone(hash), bytes.Clone(raw), nil); err != nil {
		return initialCarriedSpillFault("put", err)
	}
	return nil
}

// Get reports an absent identity as not present. Put never stores an empty
// record, so an empty one is this node's store fault.
func (s *InitialCarriedStore) Get(hash []byte) ([]byte, bool, error) {
	if s == nil || s.db == nil || len(hash) == 0 {
		return nil, false, initialCarriedSpillFault("get", nil)
	}
	raw, err := s.db.Get(hash, nil)
	if errors.Is(err, leveldb.ErrNotFound) {
		return nil, false, nil
	}
	if err != nil {
		return nil, false, initialCarriedSpillFault("get", err)
	}
	if len(raw) == 0 {
		return nil, false, initialCarriedSpillFault("empty record", nil)
	}
	return bytes.Clone(raw), true, nil
}

func (s *InitialCarriedStore) Delete(hash []byte) error {
	if s == nil || s.db == nil || len(hash) == 0 {
		return initialCarriedSpillFault("delete", nil)
	}
	if err := s.db.Delete(hash, nil); err != nil {
		return initialCarriedSpillFault("delete", err)
	}
	return nil
}

func (s *InitialCarriedStore) Empty() (bool, error) {
	if s == nil || s.db == nil {
		return false, initialCarriedSpillFault("iterate", nil)
	}
	iter := s.db.NewIterator(nil, nil)
	present := iter.First()
	err := iter.Error()
	iter.Release()
	if err != nil {
		return false, initialCarriedSpillFault("iterate", err)
	}
	return !present, nil
}

func (s *InitialCarriedStore) Close() error {
	if s == nil || s.db == nil {
		return initialCarriedSpillFault("close", nil)
	}
	closeErr := s.db.Close()
	removeErr := os.RemoveAll(s.path)
	s.db = nil
	if closeErr != nil || removeErr != nil {
		return initialCarriedSpillFault("close", errors.Join(closeErr, removeErr))
	}
	return nil
}
