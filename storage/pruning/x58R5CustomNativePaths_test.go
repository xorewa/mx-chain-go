package pruning

import (
	"sync/atomic"
	"testing"

	"github.com/multiversx/mx-chain-go/storage"
	"github.com/multiversx/mx-chain-go/storage/database"
	"github.com/multiversx/mx-chain-go/storage/mock"
	"github.com/stretchr/testify/require"
)

// A native sequence can be introduced after several custom removals. It may
// order its own rewrites but cannot promote any of those older custom fences.
func TestX58R5NativeSequenceHandoffPreservesAllCustomFences(t *testing.T) {
	path := t.TempDir()
	db, err := database.NewLevelDB(path, 30, 1, 10, 0)
	require.NoError(t, err)
	t.Cleanup(func() { _ = db.Close() })
	var current storage.Persister = &x53R4BufferedReader{PersisterStub: &mock.PersisterStub{}, native: db}
	var version atomic.Uint64
	factory := &drwaWriterFactory{
		DbFactoryHandler: &mock.PersisterFactoryStub{CreateCalled: func(string) (storage.Persister, error) { return current, nil }},
		version:          &version,
	}
	custom, err := factory.Create(path)
	require.NoError(t, err)
	keys := [][]byte{[]byte("first"), []byte("second")}
	for _, key := range keys {
		require.NoError(t, custom.Remove(key))
	}
	current = db
	reopened, err := factory.Create(path)
	require.NoError(t, err)
	native := reopened.(*drwaWriterPersister)
	for _, key := range keys {
		require.False(t, factory.removed[path][string(key)].nativeOrdered)
		require.NoError(t, native.Remove(key))
		require.NoError(t, native.Remove(key))
		require.NoError(t, native.Put(key, []byte("native replacement")))
	}
	for _, key := range keys {
		native.refreshFences(map[string][]byte{string(key): []byte("native replacement")})
		require.True(t, native.issuedRemoval(key))
	}
}
