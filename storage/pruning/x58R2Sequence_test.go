package pruning

import (
	"errors"
	"reflect"
	"sync/atomic"
	"testing"

	"github.com/multiversx/mx-chain-go/storage"
	"github.com/multiversx/mx-chain-go/storage/database"
	"github.com/multiversx/mx-chain-go/storage/mock"
	"github.com/stretchr/testify/require"
)

func TestX58R2CommitSequenceKeepsHandoffFenced(t *testing.T) {
	var committed atomic.Uint64
	var version atomic.Uint64
	store := &mock.PersisterStub{}
	factory := &drwaWriterFactory{
		version: &version,
		writes:  map[string]*drwaWriterPathWrites{"epoch": {valid: true}},
	}
	p := &drwaWriterPersister{
		Persister: store,
		owner:     factory,
		path:      "epoch",
		readCommitted: func(keys [][]byte, visit func([]byte, []byte, bool) bool) error {
			visit(keys[0], nil, false)
			return nil
		},
		committedSeq: func() (uint64, error) { return committed.Load(), nil },
	}
	key, old, replacement := []byte("writer"), []byte("old"), []byte("new")
	require.NoError(t, p.Put(key, old))
	require.NoError(t, p.Remove(key))
	require.NoError(t, p.Put(key, replacement))
	require.Equal(t, uint64(1), version.Load(), "replacement invalidates earlier writer proofs")
	committed.Store(1) // only the old Put handoff commits
	p.refreshFences(map[string][]byte{string(key): old})
	p.refreshFences(map[string][]byte{string(key): replacement})
	require.True(t, p.issuedRemoval(key))
	require.Equal(t, uint64(1), version.Load())
	committed.Store(3) // the removal and replacement now commit too
	p.refreshFences(map[string][]byte{string(key): old})
	require.True(t, p.issuedRemoval(key), "old expected bytes cannot clear the replacement fence")
	p.refreshFences(map[string][]byte{string(key): replacement})
	require.False(t, p.issuedRemoval(key))
	require.Equal(t, uint64(1), version.Load(), "verification does not change its own revision")
}

func TestX58R2CommitSequenceErrorsStayFenced(t *testing.T) {
	var version atomic.Uint64
	writeErr := errors.New("native write failed")
	store := &mock.PersisterStub{PutCalled: func([]byte, []byte) error { return writeErr }}
	factory := &drwaWriterFactory{version: &version, writes: map[string]*drwaWriterPathWrites{"epoch": {issued: 1, valid: true}}}
	p := &drwaWriterPersister{
		Persister: store, owner: factory, path: "epoch",
		committedSeq: func() (uint64, error) { return 1, nil },
	}
	factory.removed = map[string]map[string]*drwaRemovalFence{"epoch": {"writer": {
		pending: true, replacement: []byte("new"), requiredIssued: 1,
	}}}
	require.ErrorIs(t, p.Put([]byte("writer"), []byte("new")), writeErr)
	require.False(t, factory.writes["epoch"].valid)
	p.refreshFences(map[string][]byte{"writer": []byte("new")})
	require.True(t, p.issuedRemoval([]byte("writer")))
	require.Zero(t, version.Load())
}

func TestX58R2RemoveFailureInvalidatesSequence(t *testing.T) {
	var version atomic.Uint64
	removeErr := errors.New("native removal failed")
	store := &mock.PersisterStub{RemoveCalled: func([]byte) error { return removeErr }}
	factory := &drwaWriterFactory{version: &version, writes: map[string]*drwaWriterPathWrites{"epoch": {valid: true}}}
	p := &drwaWriterPersister{Persister: store, owner: factory, path: "epoch"}
	require.ErrorIs(t, p.Remove([]byte("writer")), removeErr)
	require.False(t, factory.writes["epoch"].valid)
	require.True(t, p.issuedRemoval([]byte("writer")))
}

func TestX58R2UnexpectedNativeWritesInvalidateSequence(t *testing.T) {
	var version atomic.Uint64
	db, err := database.NewLevelDB(t.TempDir(), 30, 1, 10, 0)
	require.NoError(t, err)
	defer func() { _ = db.Close() }()
	factory := &drwaWriterFactory{
		DbFactoryHandler: &mock.PersisterFactoryStub{CreateCalled: func(string) (storage.Persister, error) { return db, nil }},
		version:          &version,
	}
	_, err = factory.Create("epoch")
	require.NoError(t, err)
	require.True(t, factory.writes["epoch"].valid)
	require.NoError(t, db.Put([]byte("outside"), []byte("write")))
	_, err = factory.Create("epoch")
	require.NoError(t, err)
	require.False(t, factory.writes["epoch"].valid,
		"an untracked native write cannot be mistaken for a writer commit")
}

func TestX58R2PendingNativeWritesRemainValidAcrossCreate(t *testing.T) {
	var version atomic.Uint64
	db, err := database.NewLevelDB(t.TempDir(), 30, 2, 10, 0)
	require.NoError(t, err)
	defer func() { _ = db.Close() }()
	factory := &drwaWriterFactory{
		DbFactoryHandler: &mock.PersisterFactoryStub{CreateCalled: func(string) (storage.Persister, error) { return db, nil }},
		version:          &version,
	}
	first, err := factory.Create("epoch")
	require.NoError(t, err)
	require.NoError(t, first.Put([]byte("writer"), []byte("old")))
	seq, err := drwaLevelDBCommittedSequence(db)()
	require.NoError(t, err)
	require.Zero(t, seq, "the first operation remains in the native batch")
	second, err := factory.Create("epoch")
	require.NoError(t, err)
	require.True(t, factory.writes["epoch"].valid, "a pending batch is not an unexpected write")
	require.NoError(t, second.Put([]byte("another"), []byte("record")))
	seq, err = drwaLevelDBCommittedSequence(db)()
	require.NoError(t, err)
	require.Equal(t, uint64(2), seq)
}

func TestX58R2CommitSequenceReadFailureStaysFenced(t *testing.T) {
	for _, tc := range []struct {
		name string
		seq  func() (uint64, error)
	}{
		{"read error", func() (uint64, error) { return 0, errors.New("snapshot unavailable") }},
		{"unexpected advance", func() (uint64, error) { return 2, nil }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var version atomic.Uint64
			factory := &drwaWriterFactory{
				version: &version,
				writes:  map[string]*drwaWriterPathWrites{"epoch": {issued: 1, valid: true}},
				removed: map[string]map[string]*drwaRemovalFence{"epoch": {"writer": {
					pending: true, replacement: []byte("new"), requiredIssued: 1,
				}}},
			}
			p := &drwaWriterPersister{owner: factory, path: "epoch", committedSeq: tc.seq}
			p.refreshFences(map[string][]byte{"writer": []byte("new")})
			require.False(t, factory.writes["epoch"].valid)
			require.True(t, p.issuedRemoval([]byte("writer")))
			require.Zero(t, version.Load())
		})
	}
}

func TestX58R2NativeCommittedSequence(t *testing.T) {
	require.Nil(t, drwaLevelDBCommittedSequence(&struct{}{}))
	require.Nil(t, drwaLevelDBCommittedSequence(nil))
	db, err := database.NewLevelDB(t.TempDir(), 30, 1, 10, 0)
	require.NoError(t, err)
	seq := drwaLevelDBCommittedSequence(db)
	require.NotNil(t, seq)
	start, err := seq()
	require.NoError(t, err)
	require.NoError(t, db.Put([]byte("writer"), []byte("value")))
	after, err := seq()
	require.NoError(t, err)
	require.Equal(t, start+1, after)
	_, handle, ok := drwaLevelDBFields(reflect.ValueOf(db))
	require.True(t, ok)
	require.NoError(t, (*handle).Close())
	_, err = seq()
	require.Error(t, err, "a closed underlying database is not a commit proof")
	_ = db.Close()
}

func TestX58R2ClosedNativeSequenceFailsClosed(t *testing.T) {
	db, err := database.NewLevelDB(t.TempDir(), 30, 1, 10, 0)
	require.NoError(t, err)
	seq := drwaLevelDBCommittedSequence(db)
	require.NotNil(t, seq)
	require.NoError(t, db.Close())
	_, err = seq()
	require.ErrorIs(t, err, storage.ErrDBIsClosed)
}
