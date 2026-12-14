package pruning

import (
	"sync/atomic"
	"testing"

	"github.com/multiversx/mx-chain-go/storage"
	"github.com/multiversx/mx-chain-go/storage/database"
	"github.com/multiversx/mx-chain-go/storage/mock"
	"github.com/stretchr/testify/require"
)

// A newly introduced native persister cannot erase a prior custom removal
// fence by issuing its own Remove/Put: the custom writer may still commit late.
func TestX48CustomThenNativeRemoveCannotEraseFence(t *testing.T) {
	path := t.TempDir()
	db, err := database.NewLevelDB(path, 30, 1, 10, 0)
	require.NoError(t, err)
	t.Cleanup(func() { _ = db.Close() })
	var current storage.Persister = &x53R4BufferedReader{PersisterStub: &mock.PersisterStub{}, native: db}
	var version atomic.Uint64
	factory := &drwaWriterFactory{DbFactoryHandler: &mock.PersisterFactoryStub{CreateCalled: func(string) (storage.Persister, error) { return current, nil }}, version: &version}
	custom, err := factory.Create(path)
	require.NoError(t, err)
	key, replacement := []byte("writer"), []byte("replacement")
	require.NoError(t, custom.Remove(key))
	require.NoError(t, custom.Put(key, replacement))
	require.True(t, custom.(*drwaWriterPersister).issuedRemoval(key))
	current = db
	reopened, err := factory.Create(path)
	require.NoError(t, err)
	native := reopened.(*drwaWriterPersister)
	require.NoError(t, native.Remove(key))
	require.NoError(t, native.Put(key, replacement))
	native.refreshFences(map[string][]byte{string(key): replacement})
	require.True(t, native.issuedRemoval(key), "new native writes cannot order a prior custom removal")
}
