//go:build drwa_op02_qualification

package processing

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/multiversx/mx-chain-go/storage"
	"github.com/stretchr/testify/require"
	"github.com/syndtr/goleveldb/leveldb"
)

func TestQualOP02ColdProgressNeverWritesCopiedDB(t *testing.T) {
	root := t.TempDir()
	path := filepath.Join(root, "retention", "0")
	require.NoError(t, os.MkdirAll(path, 0700))
	w, err := leveldb.OpenFile(path, nil)
	require.NoError(t, err)
	require.NoError(t, w.Put([]byte(selectedMetaReplayKey), []byte("old"), nil))
	require.NoError(t, w.Put([]byte(finalityRetentionKey), []byte("pinned"), nil))
	require.NoError(t, w.Close())
	copy, err := openOP02ColdStorer(root, map[uint32]string{0: path})
	require.NoError(t, err)
	progress := &op02ColdProgress{Storer: copy, maxBytes: 512}
	got, err := progress.Get([]byte(selectedMetaReplayKey))
	require.NoError(t, err)
	require.Equal(t, []byte("old"), got)
	require.NoError(t, progress.Put([]byte(selectedMetaReplayKey), []byte("new")))
	got, err = progress.Get([]byte(selectedMetaReplayKey))
	require.NoError(t, err)
	require.Equal(t, []byte("new"), got)
	require.ErrorIs(t, progress.Put([]byte(finalityRetentionKey), []byte("forgery")), errOP02ColdCopy)
	require.ErrorIs(t, progress.Remove([]byte(finalityRetentionKey)), errOP02ColdCopy)
	require.ErrorIs(t, progress.Put([]byte(initialShardHistoryCursorKey), make([]byte, 513)), errOP02ColdCopy)
	require.NoError(t, progress.Remove([]byte(selectedMetaReplayKey)))
	_, err = progress.Get([]byte(selectedMetaReplayKey))
	require.ErrorIs(t, err, storage.ErrKeyNotFound)
	require.NoError(t, copy.Close())
	reopened, err := openOP02ColdStorer(root, map[uint32]string{0: path})
	require.NoError(t, err)
	defer reopened.Close()
	got, err = reopened.Get([]byte(selectedMetaReplayKey))
	require.NoError(t, err)
	require.Equal(t, []byte("old"), got)
	got, err = reopened.Get([]byte(finalityRetentionKey))
	require.NoError(t, err)
	require.Equal(t, []byte("pinned"), got)
}
