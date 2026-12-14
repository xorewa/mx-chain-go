package pruning

import (
	"sync/atomic"
	"testing"

	"github.com/multiversx/mx-chain-go/storage"
	"github.com/multiversx/mx-chain-go/storage/database"
	"github.com/multiversx/mx-chain-go/storage/mock"
	"github.com/stretchr/testify/require"
)

// A path first used by a native persister can later be supplied by a custom
// factory. Custom writes cannot inherit the old native sequence proof.
func TestX53R4CustomFenceCannotInheritNativeSequence(t *testing.T) {
	var version atomic.Uint64
	factory := &drwaWriterFactory{
		version: &version,
		writes:  map[string]*drwaWriterPathWrites{"epoch": {valid: true}},
	}
	custom := &drwaWriterPersister{Persister: &mock.PersisterStub{}, owner: factory, path: "epoch"}
	key, replacement := []byte("writer"), []byte("replacement")
	require.NoError(t, custom.Remove(key))
	require.NoError(t, custom.Put(key, replacement))
	require.True(t, custom.issuedRemoval(key))

	// A reopened native DB can have the same numeric sequence from unrelated
	// operations. Neither custom operation has a native commit proof.
	native := &drwaWriterPersister{
		owner: factory, path: "epoch",
		committedSeq: func() (uint64, error) { return 2, nil },
	}
	native.refreshFences(map[string][]byte{string(key): replacement})
	require.True(t, native.issuedRemoval(key), "a custom removal must remain fenced")
}

type x53R4CustomCommittedReader struct{ *mock.PersisterStub }

func (*x53R4CustomCommittedReader) ReadPersistedWriterRecords(keys [][]byte, visit func([]byte, []byte, bool) bool) error {
	for _, key := range keys {
		if !visit(key, nil, false) {
			break
		}
	}
	return nil
}

type x53R4BufferedReader struct {
	*mock.PersisterStub
	native storage.Persister
}

func (p *x53R4BufferedReader) ReadPersistedWriterRecords(keys [][]byte, visit func([]byte, []byte, bool) bool) error {
	return drwaLevelDBCommittedReader(p.native)(keys, visit)
}

func TestX53R4MixedFactoryReopenKeepsCustomFence(t *testing.T) {
	path := t.TempDir()
	first, err := database.NewLevelDB(path, 30, 1, 10, 0)
	require.NoError(t, err)
	var current storage.Persister = first
	var version atomic.Uint64
	factory := &drwaWriterFactory{
		DbFactoryHandler: &mock.PersisterFactoryStub{CreateCalled: func(string) (storage.Persister, error) { return current, nil }},
		version:          &version,
	}
	firstWrapped, err := factory.Create(path)
	require.NoError(t, err)
	require.NoError(t, firstWrapped.Close()) // temporary native close retains the path state

	current = &x53R4CustomCommittedReader{PersisterStub: &mock.PersisterStub{}}
	custom, err := factory.Create(path)
	require.NoError(t, err)
	key, replacement := []byte("writer"), []byte("replacement")
	require.NoError(t, custom.Remove(key))
	require.NoError(t, custom.Put(key, replacement))

	second, err := database.NewLevelDB(path, 30, 1, 10, 0)
	require.NoError(t, err)
	t.Cleanup(func() { _ = second.Close() })
	require.NoError(t, second.Put([]byte("unrelated"), []byte("x")))
	require.NoError(t, second.Put(key, replacement))
	current = second
	secondWrapped, err := factory.Create(path)
	require.NoError(t, err)
	native := secondWrapped.(*drwaWriterPersister)
	require.True(t, native.issuedRemoval(key))
	native.refreshFences(map[string][]byte{string(key): replacement})
	require.True(t, native.issuedRemoval(key), "custom writes have no native commit-order proof")
}

func TestX53R4MixedFactoryLateCustomWriteStillFenced(t *testing.T) {
	path := t.TempDir()
	db, err := database.NewLevelDB(path, 30, 1, 10, 0)
	require.NoError(t, err)
	t.Cleanup(func() { _ = db.Close() })
	var current storage.Persister = db
	var version atomic.Uint64
	factory := &drwaWriterFactory{
		DbFactoryHandler: &mock.PersisterFactoryStub{CreateCalled: func(string) (storage.Persister, error) { return current, nil }},
		version:          &version,
	}
	_, err = factory.Create(path) // establish native sequence state
	require.NoError(t, err)
	current = &x53R4BufferedReader{PersisterStub: &mock.PersisterStub{}, native: db}
	custom, err := factory.Create(path)
	require.NoError(t, err)
	key, old, replacement := []byte("writer"), []byte("old buffered writer"), []byte("replacement")
	require.NoError(t, custom.Put(key, old))
	require.NoError(t, custom.Remove(key))
	require.NoError(t, custom.Put(key, replacement))
	for _, key := range []string{"other-1", "other-2", "other-3"} {
		require.NoError(t, db.Put([]byte(key), []byte("x")))
	}
	current = db
	reopened, err := factory.Create(path)
	require.NoError(t, err)
	native := reopened.(*drwaWriterPersister)
	native.refreshFences(map[string][]byte{string(key): replacement})
	// The custom store's older buffered Put can now commit after the
	// unrelated native sequence advances.
	require.NoError(t, db.Put(key, old))
	var got []byte
	require.NoError(t, native.readCommitted([][]byte{key}, func(_ []byte, raw []byte, found bool) bool {
		if found {
			got = raw
		}
		return true
	}))
	require.Equal(t, old, got)
	require.True(t, native.issuedRemoval(key), "old committed bytes still require the custom removal fence")
}

func TestX58R4CustomOperationsDoNotAdvanceNativeSequence(t *testing.T) {
	var version atomic.Uint64
	state := &drwaWriterPathWrites{valid: true}
	factory := &drwaWriterFactory{
		version: &version,
		writes:  map[string]*drwaWriterPathWrites{"epoch": state},
	}
	custom := &drwaWriterPersister{Persister: &mock.PersisterStub{}, owner: factory, path: "epoch"}
	key := []byte("writer")
	require.NoError(t, custom.Remove(key))
	require.NoError(t, custom.Put(key, []byte("replacement")))
	require.Equal(t, uint64(0), state.issued)
	require.False(t, state.valid, "unordered writes invalidate an earlier native sequence proof")
	fence := factory.removed["epoch"][string(key)]
	require.NotNil(t, fence)
	require.False(t, fence.nativeOrdered)
	require.False(t, fence.pending)
}

func TestX58R4NativePutCannotPromoteCustomFence(t *testing.T) {
	var version atomic.Uint64
	state := &drwaWriterPathWrites{valid: true}
	factory := &drwaWriterFactory{
		version: &version,
		writes:  map[string]*drwaWriterPathWrites{"epoch": state},
	}
	key, replacement := []byte("writer"), []byte("replacement")
	custom := &drwaWriterPersister{Persister: &mock.PersisterStub{}, owner: factory, path: "epoch"}
	require.NoError(t, custom.Remove(key))
	state.valid = true // Even a new native proof cannot order the custom removal.
	native := &drwaWriterPersister{
		Persister: &mock.PersisterStub{}, owner: factory, path: "epoch",
		committedSeq: func() (uint64, error) { return 1, nil },
	}
	require.NoError(t, native.Put(key, replacement))
	require.False(t, factory.removed["epoch"][string(key)].pending)
	native.refreshFences(map[string][]byte{string(key): replacement})
	require.True(t, native.issuedRemoval(key))
}

func TestX58R4CustomPutCannotArmEarlierNativeFence(t *testing.T) {
	var version atomic.Uint64
	state := &drwaWriterPathWrites{valid: true}
	factory := &drwaWriterFactory{
		version: &version,
		writes:  map[string]*drwaWriterPathWrites{"epoch": state},
	}
	key := []byte("writer")
	native := &drwaWriterPersister{
		Persister: &mock.PersisterStub{}, owner: factory, path: "epoch",
		committedSeq: func() (uint64, error) { return 1, nil },
	}
	require.NoError(t, native.Remove(key))
	custom := &drwaWriterPersister{Persister: &mock.PersisterStub{}, owner: factory, path: "epoch"}
	require.NoError(t, custom.Put(key, []byte("replacement")))
	require.Equal(t, uint64(1), state.issued)
	require.False(t, state.valid)
	require.False(t, factory.removed["epoch"][string(key)].pending)
}
