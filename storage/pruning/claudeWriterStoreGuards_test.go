package pruning_test

import (
	"errors"
	"fmt"
	"sync/atomic"
	"testing"

	"github.com/multiversx/mx-chain-go/storage"
	"github.com/multiversx/mx-chain-go/storage/database"
	"github.com/multiversx/mx-chain-go/storage/mock"
	"github.com/multiversx/mx-chain-go/storage/pruning"
	"github.com/stretchr/testify/require"
)

func (s *claudeDurableStore) commitPut(key string, value []byte) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.durable[key] = append([]byte(nil), value...)
}

func claudeFencedWriter(t *testing.T) (*claudeDurableStore, *pruning.DRWAWriterStorer, string, []byte) {
	t.Helper()
	key, raw := "writer", []byte("committed value")
	store := newClaudeDurableStore(map[string][]byte{key: raw})
	writer := claudeWriterOn(t, store)
	require.NoError(t, writer.VerifyPersistedWriterBatch(0, map[string][]byte{key: raw}))
	require.NoError(t, writer.RemoveFromCurrentEpoch([]byte(key)))
	return store, writer, key, raw
}

func TestClaudeWriterFenceSurvivesUnprovenRewrite(t *testing.T) {
	t.Run("old bytes still committed", func(t *testing.T) {
		store, writer, key, raw := claudeFencedWriter(t)
		require.NoError(t, writer.PutInEpoch([]byte(key), raw, 0))
		require.ErrorIs(t, writer.VerifyPersistedWriterBatch(0, map[string][]byte{key: raw}), storage.ErrKeyNotFound,
			"the removal has not committed, so the old bytes cannot prove the rewrite")
		store.commitDelete(key)
		store.commitPut(key, raw)
		require.ErrorIs(t, writer.VerifyPersistedWriterBatch(0, map[string][]byte{key: raw}), storage.ErrKeyNotFound,
			"a rewrite that saw the old bytes leaves the fence in place")
	})
	t.Run("committed read fails", func(t *testing.T) {
		store, writer, key, raw := claudeFencedWriter(t)
		store.commitDelete(key)
		readErr := errors.New("committed store unavailable")
		store.readErr.Store(&readErr)
		before, _ := writer.EpochStorageRevision()
		require.NoError(t, writer.PutInEpoch([]byte(key), raw, 0))
		after, _ := writer.EpochStorageRevision()
		store.readErr.Store(nil)
		store.commitPut(key, raw)
		require.Equal(t, before, after, "no fence was cleared")
		require.ErrorIs(t, writer.VerifyPersistedWriterBatch(0, map[string][]byte{key: raw}), storage.ErrKeyNotFound)
	})
	t.Run("committed read visits nothing", func(t *testing.T) {
		store, writer, key, raw := claudeFencedWriter(t)
		store.commitDelete(key)
		store.skipVisit.Store(true)
		require.NoError(t, writer.PutInEpoch([]byte(key), raw, 0))
		store.skipVisit.Store(false)
		store.commitPut(key, raw)
		require.ErrorIs(t, writer.VerifyPersistedWriterBatch(0, map[string][]byte{key: raw}), storage.ErrKeyNotFound)
	})
	t.Run("committed absence does not prove ordering", func(t *testing.T) {
		store, writer, key, raw := claudeFencedWriter(t)
		store.commitDelete(key)
		before, _ := writer.EpochStorageRevision()
		require.NoError(t, writer.PutInEpoch([]byte(key), raw, 0))
		after, _ := writer.EpochStorageRevision()
		require.Equal(t, before, after)
		store.commitPut(key, raw)
		require.ErrorIs(t, writer.VerifyPersistedWriterBatch(0, map[string][]byte{key: raw}), storage.ErrKeyNotFound)
	})
}

func TestClaudeWriterVerificationRequiresEveryRecordVisited(t *testing.T) {
	key, raw := "writer", []byte("committed value")
	store := newClaudeDurableStore(map[string][]byte{key: raw})
	writer := claudeWriterOn(t, store)
	store.skipVisit.Store(true)
	require.ErrorIs(t, writer.VerifyPersistedWriterBatch(0, map[string][]byte{key: raw}), storage.ErrKeyNotFound)
	store.skipVisit.Store(false)
	readErr := errors.New("committed store unavailable")
	store.readErr.Store(&readErr)
	require.ErrorIs(t, writer.VerifyPersistedWriterBatch(0, map[string][]byte{key: raw}), storage.ErrKeyNotFound)
	store.readErr.Store(nil)
	require.ErrorIs(t, writer.VerifyPersistedWriterBatch(0, map[string][]byte{key: []byte("other bytes")}), storage.ErrKeyNotFound)
	require.NoError(t, writer.VerifyPersistedWriterBatch(0, map[string][]byte{key: raw}))
	require.NoError(t, writer.VerifyPersistedWriterBatch(0, map[string][]byte{}))
	require.ErrorIs(t, writer.VerifyPersistedWriterBatch(0, map[string][]byte{"absent": {}}), storage.ErrKeyNotFound,
		"an absent writer never matches empty expected bytes")
	require.ErrorIs(t, writer.VerifyPersistedWriterBatch(0, map[string][]byte{"absent": nil}), storage.ErrKeyNotFound)
}

func TestClaudeLevelDBCommittedReaderLayout(t *testing.T) {
	require.Nil(t, pruning.DRWALevelDBCommittedReader(&struct{ value int }{}), "a foreign layout has no committed reader")
	require.Nil(t, pruning.DRWALevelDBCommittedReader((*struct{ value int })(nil)))
	require.Nil(t, pruning.DRWALevelDBCommittedReader(struct{}{}))
	require.Nil(t, pruning.DRWALevelDBCommittedReader(&struct{ baseLevelDb *struct{} }{}), "a nil base has no handle")
	require.Nil(t, pruning.DRWALevelDBCommittedReader(&struct{ baseLevelDb *struct{ mutDb int } }{baseLevelDb: &struct{ mutDb int }{}}),
		"a changed native layout leaves the reader absent")
	type foreignBase struct {
		mutDb int
		db    int
	}
	require.Nil(t, pruning.DRWALevelDBCommittedReader(&struct{ baseLevelDb *foreignBase }{baseLevelDb: &foreignBase{}}),
		"fields of other types leave the reader absent")

	for _, open := range []func(string) (storage.Persister, error){
		func(path string) (storage.Persister, error) { return database.NewSerialDB(path, 30, 1, 10, 0) },
		func(path string) (storage.Persister, error) { return database.NewLevelDB(path, 30, 1, 10, 0) },
	} {
		db, err := open(t.TempDir())
		require.NoError(t, err)
		read := pruning.DRWALevelDBCommittedReader(db)
		require.NotNil(t, read)
		require.NoError(t, db.Put([]byte("a"), []byte("committed")))
		var got []string
		require.NoError(t, read([][]byte{[]byte("a"), []byte("b")}, func(key, raw []byte, found bool) bool {
			got = append(got, fmt.Sprintf("%s=%s/%t", key, raw, found))
			return true
		}))
		require.Equal(t, []string{"a=committed/true", "b=/false"}, got)
		visits := 0
		require.NoError(t, read([][]byte{[]byte("a"), []byte("b")}, func([]byte, []byte, bool) bool { visits++; return false }))
		require.Equal(t, 1, visits, "the visitor stops the read")
		require.NoError(t, db.Close())
		require.ErrorIs(t, read([][]byte{[]byte("a")}, func([]byte, []byte, bool) bool { return true }), storage.ErrDBIsClosed)
	}

	db, err := database.NewSerialDB(t.TempDir(), 30, 1, 10, 0)
	require.NoError(t, err)
	read := pruning.DRWALevelDBCommittedReader(db)
	require.NoError(t, pruning.CloseDRWALevelDBUnderPersister(db))
	visits := 0
	require.Error(t, read([][]byte{[]byte("a")}, func([]byte, []byte, bool) bool { visits++; return true }),
		"a LevelDB read error proves nothing")
	require.Zero(t, visits)
}

// claudeCountingSerialDB is a real serial LevelDB whose committed reads go
// through the adapter's exact-key reader and are counted.
type claudeCountingSerialDB struct {
	storage.Persister
	read  func([][]byte, func([]byte, []byte, bool) bool) error
	reads atomic.Int64
}

func (c *claudeCountingSerialDB) ReadPersistedWriterRecords(keys [][]byte, visit func([]byte, []byte, bool) bool) error {
	c.reads.Add(int64(len(keys)))
	return c.read(keys, visit)
}

func TestClaudeWriterReadsOnLargeCommittedLevelDB(t *testing.T) {
	const records, batch = 20000, 1000
	var counted *claudeCountingSerialDB
	args := x10DiskWriterArgs(t, t.TempDir(), batch)
	args.PruningEnabled = false
	args.PersisterFactory = &mock.PersisterFactoryStub{CreateCalled: func(path string) (storage.Persister, error) {
		db, err := database.NewSerialDB(path, 30, batch, 10, 0)
		if err != nil {
			return nil, err
		}
		counted = &claudeCountingSerialDB{Persister: db, read: pruning.DRWALevelDBCommittedReader(db)}
		return counted, nil
	}}
	writer, err := pruning.NewDRWAWriterStorer(args, false, 0)
	require.NoError(t, err)
	t.Cleanup(func() { require.NoError(t, writer.Close()) })
	key := func(i int) string { return fmt.Sprintf("k%08d", i) }
	value := func(i int) []byte { return []byte(fmt.Sprintf("value-%d", i)) }
	for i := 0; i < records; i++ {
		require.NoError(t, writer.PutInEpoch([]byte(key(i)), value(i), 0))
	}
	measure := func(name string, want int64, run func()) {
		before := counted.reads.Load()
		run()
		require.Equal(t, want, counted.reads.Load()-before, name)
	}
	last := records - 1
	measure("present writer near the end", 1, func() {
		require.NoError(t, writer.VerifyPersistedWriterBatch(0, map[string][]byte{key(last): value(last)}))
	})
	measure("absent writer after every record", 1, func() {
		require.ErrorIs(t, writer.VerifyPersistedWriterBatch(0, map[string][]byte{"k99999999": []byte("x")}), storage.ErrKeyNotFound)
	})
	measure("eight-record batch", 8, func() {
		expected := map[string][]byte{}
		for i := records - 8; i < records; i++ {
			expected[key(i)] = value(i)
		}
		require.NoError(t, writer.VerifyPersistedWriterBatch(0, expected))
	})
	middle := records / 2
	measure("explicit removal", 0, func() { require.NoError(t, writer.Remove([]byte(key(middle)))) })
	measure("rewrite before the deletion commits", 0, func() {
		require.NoError(t, writer.PutInEpoch([]byte(key(middle)), value(middle), 0))
	})
	require.ErrorIs(t, writer.VerifyPersistedWriterBatch(0, map[string][]byte{key(middle): value(middle)}), storage.ErrKeyNotFound,
		"the removal is still buffered and fenced")
}
