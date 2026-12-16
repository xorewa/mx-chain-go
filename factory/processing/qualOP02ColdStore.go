//go:build drwa_op02_qualification

package processing

import (
	"bytes"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"

	"github.com/multiversx/mx-chain-core-go/data"
	"github.com/multiversx/mx-chain-go/storage"
	"github.com/syndtr/goleveldb/leveldb"
	"github.com/syndtr/goleveldb/leveldb/opt"
	"github.com/syndtr/goleveldb/leveldb/util"
)

var errOP02ColdCopy = errors.New("OP02 cold database copy unavailable")

// op02ColdStorer opens only named epoch units of a stopped node's separate
// copy. The Go LevelDB read-only option prevents journal creation and writes.
// No path from the running node is accepted by the qualification command.
type op02ColdStorer struct {
	dbs    map[uint32]*leveldb.DB
	epochs []uint32
}

func op02ColdPath(root, path string) error {
	if !filepath.IsAbs(root) || !filepath.IsAbs(path) || filepath.Clean(root) == filepath.Clean(path) {
		return errOP02ColdCopy
	}
	rel, err := filepath.Rel(root, path)
	if err != nil || rel == "." || rel == ".." || strings.HasPrefix(rel, ".."+string(os.PathSeparator)) {
		return errOP02ColdCopy
	}
	for current := filepath.Clean(path); ; current = filepath.Dir(current) {
		info, err := os.Lstat(current)
		if err != nil || info.Mode()&os.ModeSymlink != 0 || !info.IsDir() {
			return errOP02ColdCopy
		}
		if current == filepath.Clean(root) {
			break
		}
	}
	if _, err := os.Stat(filepath.Join(path, "CURRENT")); err != nil {
		return errOP02ColdCopy
	}
	return nil
}

func openOP02ColdStorer(root string, epochs map[uint32]string) (*op02ColdStorer, error) {
	if len(epochs) == 0 || len(epochs) > 1024 {
		return nil, errOP02ColdCopy
	}
	result := &op02ColdStorer{dbs: make(map[uint32]*leveldb.DB, len(epochs))}
	for epoch, path := range epochs {
		if op02ColdPath(root, path) != nil {
			_ = result.Close()
			return nil, errOP02ColdCopy
		}
		db, err := leveldb.OpenFile(path, &opt.Options{ReadOnly: true})
		if err != nil {
			_ = result.Close()
			return nil, errors.Join(errOP02ColdCopy, err)
		}
		result.dbs[epoch] = db
		result.epochs = append(result.epochs, epoch)
	}
	sort.Slice(result.epochs, func(i, j int) bool { return result.epochs[i] < result.epochs[j] })
	return result, nil
}

func (s *op02ColdStorer) latest() (*leveldb.DB, error) {
	if s == nil || len(s.epochs) == 0 {
		return nil, errOP02ColdCopy
	}
	return s.dbs[s.epochs[len(s.epochs)-1]], nil
}

func (s *op02ColdStorer) GetFromEpoch(key []byte, epoch uint32) ([]byte, error) {
	if s == nil || len(key) == 0 || s.dbs[epoch] == nil {
		return nil, storage.ErrKeyNotFound
	}
	value, err := s.dbs[epoch].Get(key, nil)
	if errors.Is(err, leveldb.ErrNotFound) {
		return nil, storage.ErrKeyNotFound
	}
	return value, err
}

func (s *op02ColdStorer) Get(key []byte) ([]byte, error) {
	if s == nil || len(s.epochs) == 0 || len(key) == 0 {
		return nil, storage.ErrKeyNotFound
	}
	var selected []byte
	for _, epoch := range s.epochs {
		value, err := s.dbs[epoch].Get(key, nil)
		if errors.Is(err, leveldb.ErrNotFound) {
			continue
		}
		if err != nil {
			return nil, err
		}
		if selected != nil && !bytes.Equal(selected, value) {
			return nil, errOP02ColdCopy
		}
		selected = value
	}
	if selected == nil {
		return nil, storage.ErrKeyNotFound
	}
	return selected, nil
}

func (s *op02ColdStorer) Has(key []byte) error { _, err := s.Get(key); return err }

func (s *op02ColdStorer) SearchFirst(prefix []byte) ([]byte, error) {
	db, err := s.latest()
	if err != nil || len(prefix) == 0 {
		return nil, storage.ErrKeyNotFound
	}
	it := db.NewIterator(util.BytesPrefix(prefix), nil)
	defer it.Release()
	if !it.Next() {
		return nil, storage.ErrKeyNotFound
	}
	return append([]byte(nil), it.Value()...), it.Error()
}

func (s *op02ColdStorer) GetBulkFromEpoch(keys [][]byte, epoch uint32) ([]data.KeyValuePair, error) {
	result := make([]data.KeyValuePair, 0, len(keys))
	for _, key := range keys {
		value, err := s.GetFromEpoch(key, epoch)
		if err != nil {
			return nil, err
		}
		result = append(result, data.KeyValuePair{Key: append([]byte(nil), key...), Value: value})
	}
	return result, nil
}

func (s *op02ColdStorer) GetOldestEpoch() (uint32, error) {
	if s == nil || len(s.epochs) == 0 {
		return 0, errOP02ColdCopy
	}
	return s.epochs[0], nil
}

func (s *op02ColdStorer) RangeKeys(handler func(key, value []byte) bool) {
	db, err := s.latest()
	if err != nil || handler == nil {
		return
	}
	it := db.NewIterator(nil, nil)
	defer it.Release()
	for it.Next() {
		if !handler(append([]byte(nil), it.Key()...), append([]byte(nil), it.Value()...)) {
			return
		}
	}
}

func (s *op02ColdStorer) Close() error {
	if s == nil {
		return nil
	}
	var err error
	for _, db := range s.dbs {
		err = errors.Join(err, db.Close())
	}
	s.dbs = nil
	s.epochs = nil
	return err
}

func (*op02ColdStorer) Put([]byte, []byte) error                { return errOP02ColdCopy }
func (*op02ColdStorer) PutInEpoch([]byte, []byte, uint32) error { return errOP02ColdCopy }
func (*op02ColdStorer) RemoveFromCurrentEpoch([]byte) error     { return errOP02ColdCopy }
func (*op02ColdStorer) Remove([]byte) error                     { return errOP02ColdCopy }
func (*op02ColdStorer) DestroyUnit() error                      { return errOP02ColdCopy }
func (*op02ColdStorer) ClearCache()                             {}
func (s *op02ColdStorer) IsInterfaceNil() bool                  { return s == nil }

var _ storage.Storer = (*op02ColdStorer)(nil)

func op02ColdUnitError(unit string, err error) error {
	return fmt.Errorf("%w: unit %s: %v", errOP02ColdCopy, unit, err)
}
