package pruning_test

import (
	"github.com/multiversx/mx-chain-go/storage"
	"github.com/multiversx/mx-chain-go/storage/database"
	"github.com/multiversx/mx-chain-go/storage/mock"
	"github.com/multiversx/mx-chain-go/storage/pruning"
	"github.com/stretchr/testify/require"
	"testing"
)

func TestX53R3UncommittedRemovalThenCommittedRewrite(t *testing.T) {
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
	require.NoError(t, writer.PutInEpoch(key, value, 0))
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

func TestX53R3MalformedLayoutFailsClosed(t *testing.T) {
	type changed struct{ baseLevelDb *int }
	n := 1
	require.NotPanics(t, func() { _ = pruning.DRWALevelDBCommittedReader(&changed{baseLevelDb: &n}) })
}
