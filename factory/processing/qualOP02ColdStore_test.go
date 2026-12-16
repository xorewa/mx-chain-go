//go:build drwa_op02_qualification

package processing

import (
	"errors"
	"os"
	"path/filepath"
	"testing"

	"github.com/multiversx/mx-chain-go/storage"
	"github.com/stretchr/testify/require"
	"github.com/syndtr/goleveldb/leveldb"
)

func TestQualOP02ColdStoreReadOnlyCopy(t *testing.T) {
	root := t.TempDir()
	path := filepath.Join(root, "headers", "0")
	require.NoError(t, os.MkdirAll(path, 0700))
	w, err := leveldb.OpenFile(path, nil)
	require.NoError(t, err)
	require.NoError(t, w.Put([]byte("selected"), []byte("record"), nil))
	require.NoError(t, w.Close())
	before, err := os.ReadFile(filepath.Join(path, "CURRENT"))
	require.NoError(t, err)
	s, err := openOP02ColdStorer(root, map[uint32]string{0: path})
	require.NoError(t, err)
	got, err := s.GetFromEpoch([]byte("selected"), 0)
	require.NoError(t, err)
	require.Equal(t, []byte("record"), got)
	got, err = s.Get([]byte("selected"))
	require.NoError(t, err)
	require.Equal(t, []byte("record"), got)
	require.ErrorIs(t, s.Put([]byte("selected"), []byte("changed")), errOP02ColdCopy)
	require.ErrorIs(t, s.Remove([]byte("selected")), errOP02ColdCopy)
	require.ErrorIs(t, s.PutInEpoch([]byte("selected"), nil, 0), errOP02ColdCopy)
	require.ErrorIs(t, s.RemoveFromCurrentEpoch([]byte("selected")), errOP02ColdCopy)
	require.ErrorIs(t, s.DestroyUnit(), errOP02ColdCopy)
	_, err = s.GetFromEpoch([]byte("selected"), 1)
	require.ErrorIs(t, err, storage.ErrKeyNotFound)
	_, err = s.Get([]byte("missing"))
	require.ErrorIs(t, err, storage.ErrKeyNotFound)
	require.NoError(t, s.Close())
	after, err := os.ReadFile(filepath.Join(path, "CURRENT"))
	require.NoError(t, err)
	require.Equal(t, before, after)
}

func TestQualOP02ColdStoreRefusesForeignOrMissingCopy(t *testing.T) {
	root := t.TempDir()
	outside := t.TempDir()
	_, err := openOP02ColdStorer(root, map[uint32]string{0: outside})
	require.ErrorIs(t, err, errOP02ColdCopy)
	_, err = openOP02ColdStorer(root, map[uint32]string{0: filepath.Join(root, "missing")})
	require.ErrorIs(t, err, errOP02ColdCopy)
	link := filepath.Join(root, "link")
	require.NoError(t, os.Symlink(outside, link))
	_, err = openOP02ColdStorer(root, map[uint32]string{0: link})
	require.ErrorIs(t, err, errOP02ColdCopy)
	require.False(t, errors.Is(err, storage.ErrKeyNotFound))
}

func TestQualOP02ColdStoreOlderEpochAndConflictingRecord(t *testing.T) {
	root := t.TempDir()
	write := func(epoch string, value []byte) string {
		path := filepath.Join(root, "headers", epoch)
		require.NoError(t, os.MkdirAll(path, 0700))
		w, err := leveldb.OpenFile(path, nil)
		require.NoError(t, err)
		if value != nil {
			require.NoError(t, w.Put([]byte("selected"), value, nil))
		}
		require.NoError(t, w.Close())
		return path
	}
	first := write("1", []byte("original"))
	last := write("2", nil)
	s, err := openOP02ColdStorer(root, map[uint32]string{1: first, 2: last})
	require.NoError(t, err)
	got, err := s.Get([]byte("selected"))
	require.NoError(t, err)
	require.Equal(t, []byte("original"), got)
	require.NoError(t, s.Close())
	w, err := leveldb.OpenFile(last, nil)
	require.NoError(t, err)
	require.NoError(t, w.Put([]byte("selected"), []byte("forgery"), nil))
	require.NoError(t, w.Close())
	s, err = openOP02ColdStorer(root, map[uint32]string{1: first, 2: last})
	require.NoError(t, err)
	_, err = s.Get([]byte("selected"))
	require.ErrorIs(t, err, errOP02ColdCopy)
	require.NoError(t, s.Close())
}
