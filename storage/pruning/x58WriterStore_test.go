package pruning_test

import (
	"errors"
	"sync"
	"testing"

	"github.com/multiversx/mx-chain-go/storage"
	"github.com/multiversx/mx-chain-go/storage/database"
	"github.com/multiversx/mx-chain-go/storage/mock"
	"github.com/multiversx/mx-chain-go/storage/pruning"
	"github.com/stretchr/testify/require"
	goleveldb "github.com/syndtr/goleveldb/leveldb"
)

func TestX58UncommittedRemovalThenCommittedRewrite(t *testing.T) {
	args := x10DiskWriterArgs(t, t.TempDir(), 2)
	args.PruningEnabled = false
	var native storage.Persister
	args.PersisterFactory = &mock.PersisterFactoryStub{CreateCalled: func(path string) (storage.Persister, error) {
		db, err := database.NewSerialDB(path, 30, 2, 10, 0)
		native = db
		return db, err
	}}
	writer, err := pruning.NewDRWAWriterStorer(args, false, 0)
	require.NoError(t, err)
	t.Cleanup(func() { _ = writer.Close() })
	key, value := []byte("writer"), []byte("new evidence")
	require.NoError(t, writer.PutInEpoch(key, value, 0))
	require.NoError(t, writer.Remove(key))
	require.ErrorIs(t, writer.VerifyPersistedWriterBatch(0, map[string][]byte{string(key): value}), storage.ErrKeyNotFound,
		"a committed removal still fences the buffered first put")
	require.NoError(t, writer.PutInEpoch(key, value, 0))
	require.ErrorIs(t, writer.VerifyPersistedWriterBatch(0, map[string][]byte{string(key): value}), storage.ErrKeyNotFound,
		"the replacement is still buffered")
	require.NoError(t, writer.PutInEpoch([]byte("flush"), []byte("x"), 0))
	committed := pruning.DRWALevelDBCommittedReader(native)
	require.NotNil(t, committed)
	found := false
	require.NoError(t, committed([][]byte{key}, func(gotKey, raw []byte, present bool) bool {
		require.Equal(t, key, gotKey)
		require.Equal(t, value, raw)
		found = present
		return true
	}))
	require.True(t, found, "replacement is committed")
	require.NoError(t, writer.VerifyPersistedWriterBatch(0, map[string][]byte{string(key): value}), "committed rewrite must restore availability")
}

func TestX58MalformedLayoutFailsClosed(t *testing.T) {
	type changed struct{ baseLevelDb *int }
	n := 1
	require.Nil(t, pruning.DRWALevelDBCommittedReader(&n))
	require.Nil(t, pruning.DRWALevelDBCommittedReader(&changed{baseLevelDb: &n}))
	require.Nil(t, pruning.DRWALevelDBCommittedReader(&struct{ baseLevelDb int }{baseLevelDb: 1}))
	require.Nil(t, pruning.DRWALevelDBCommittedReader(&struct{ baseLevelDb *int }{}))
	type mimicBase struct {
		mutDb sync.RWMutex
		db    *goleveldb.DB
	}
	require.Nil(t, pruning.DRWALevelDBCommittedReader(&struct{ baseLevelDb *mimicBase }{baseLevelDb: &mimicBase{}}),
		"matching field names and types do not establish pinned native semantics")
}

func TestX58FailedRewriteKeepsRemovalFence(t *testing.T) {
	store, writer, key, raw := claudeFencedWriter(t)
	store.commitDelete(key)
	writeErr := errors.New("replacement write failed")
	store.PersisterStub.PutCalled = func([]byte, []byte) error { return writeErr }
	require.ErrorIs(t, writer.PutInEpoch([]byte(key), raw, 0), writeErr)
	store.commitPut(key, raw)
	require.ErrorIs(t, writer.VerifyPersistedWriterBatch(0, map[string][]byte{key: raw}), storage.ErrKeyNotFound,
		"a failed replacement cannot clear the removal fence")
}
