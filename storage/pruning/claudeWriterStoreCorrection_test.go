package pruning_test

import (
	"bytes"
	"fmt"
	"sort"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/multiversx/mx-chain-go/storage"
	"github.com/multiversx/mx-chain-go/storage/mock"
	"github.com/multiversx/mx-chain-go/storage/pruning"
	"github.com/stretchr/testify/require"
)

// claudeDurableStore is a synthetic committed store. It offers both durable
// read seams the writer adapter has recognised: the whole-store range and the
// exact-key read. Each counts the records it reads. A read can be paused after
// it has captured its view, which models a LevelDB snapshot taken before a
// concurrent batch commits.
type claudeDurableStore struct {
	*mock.PersisterStub
	mu       sync.Mutex
	durable  map[string][]byte
	sorted   []string
	visits   atomic.Int64
	reads    atomic.Int64
	pause    atomic.Bool
	captured chan struct{}
	resume   chan struct{}
	readErr  atomic.Pointer[error]
	// skipVisit makes the exact-key read return without visiting any key.
	skipVisit atomic.Bool
}

func newClaudeDurableStore(records map[string][]byte) *claudeDurableStore {
	s := &claudeDurableStore{PersisterStub: &mock.PersisterStub{}, durable: make(map[string][]byte)}
	for key, value := range records {
		s.durable[key] = bytes.Clone(value)
		s.sorted = append(s.sorted, key)
	}
	sort.Strings(s.sorted)
	return s
}

func (s *claudeDurableStore) commitDelete(key string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	delete(s.durable, key)
}

func (s *claudeDurableStore) pauseNextRead() {
	s.captured, s.resume = make(chan struct{}), make(chan struct{})
	s.pause.Store(true)
}

func (s *claudeDurableStore) maybePause() {
	if s.pause.Swap(false) {
		close(s.captured)
		<-s.resume
	}
}

func (s *claudeDurableStore) RangePersistedWriterRecords(visit func([]byte, []byte) bool) {
	type record struct{ key, value []byte }
	s.mu.Lock()
	view := make([]record, 0, len(s.durable))
	for _, key := range s.sorted {
		if value, ok := s.durable[key]; ok {
			view = append(view, record{[]byte(key), bytes.Clone(value)})
		}
	}
	s.mu.Unlock()
	s.maybePause()
	for _, r := range view {
		s.visits.Add(1)
		if !visit(r.key, r.value) {
			return
		}
	}
}

func (s *claudeDurableStore) ReadPersistedWriterRecords(keys [][]byte, visit func(key, value []byte, found bool) bool) error {
	if err := s.readErr.Load(); err != nil {
		return *err
	}
	if s.skipVisit.Load() {
		return nil
	}
	type record struct {
		value []byte
		found bool
	}
	s.mu.Lock()
	view := make([]record, len(keys))
	for i, key := range keys {
		s.reads.Add(1)
		value, found := s.durable[string(key)]
		view[i] = record{bytes.Clone(value), found}
	}
	s.mu.Unlock()
	s.maybePause()
	for i, key := range keys {
		if !visit(key, view[i].value, view[i].found) {
			return nil
		}
	}
	return nil
}

func (s *claudeDurableStore) recordsRead() int64 { return s.visits.Load() + s.reads.Load() }

func claudeWriterOn(t *testing.T, store *claudeDurableStore) *pruning.DRWAWriterStorer {
	t.Helper()
	args := getDefaultArgs()
	args.PruningEnabled = false
	args.PersisterFactory = &mock.PersisterFactoryStub{CreateCalled: func(string) (storage.Persister, error) {
		return store, nil
	}}
	writer, err := pruning.NewDRWAWriterStorer(args, false, 0)
	require.NoError(t, err)
	t.Cleanup(func() { _ = writer.Close() })
	return writer
}

// A custom reader has no commit-order proof. A captured view and a later
// rewrite both remain fenced, including after the replacement commits.
func TestClaudeWriterVerificationRejectsViewAcrossUnorderedRewrite(t *testing.T) {
	key, raw := "writer", []byte("old committed value")
	store := newClaudeDurableStore(map[string][]byte{key: raw, "z-successor": []byte("unrelated")})
	writer := claudeWriterOn(t, store)
	expected := map[string][]byte{key: raw}

	require.NoError(t, writer.VerifyPersistedWriterBatch(0, expected))
	require.NoError(t, writer.RemoveFromCurrentEpoch([]byte(key)))
	removed, _ := writer.EpochStorageRevision()
	require.ErrorIs(t, writer.VerifyPersistedWriterBatch(0, expected), storage.ErrKeyNotFound, "an issued removal fences the writer")

	store.pauseNextRead()
	verification := make(chan error, 1)
	go func() { verification <- writer.VerifyPersistedWriterBatch(0, expected) }()
	select {
	case <-store.captured:
	case err := <-verification:
		require.Failf(t, "verification returned before its committed read", "%v", err)
	case <-time.After(time.Minute):
		require.Fail(t, "verification did not reach its committed read")
	}

	store.commitDelete(key)
	rewriteErr := writer.PutInEpoch([]byte(key), raw, 0)
	rewritten, _ := writer.EpochStorageRevision()
	close(store.resume)
	verifyErr := <-verification

	require.NoError(t, rewriteErr)
	require.ErrorIs(t, verifyErr, storage.ErrKeyNotFound, "a view captured before the deletion cannot prove the writer")
	require.Equal(t, removed, rewritten, "an unordered rewrite cannot clear the fence")
	require.ErrorIs(t, writer.VerifyPersistedWriterBatch(0, expected), storage.ErrKeyNotFound, "the rewrite is not durable yet")
	store.commitPut(key, raw)
	require.ErrorIs(t, writer.VerifyPersistedWriterBatch(0, expected), storage.ErrKeyNotFound,
		"committed replacement bytes still lack an ordering proof")
}

// Finding 2. Checking one writer, removing it and rewriting it read only that
// writer's record, independent of the size of the epoch store.
func TestClaudeWriterChecksReadOnlyTheRequiredRecords(t *testing.T) {
	const records = 50000
	all := make(map[string][]byte, records)
	for i := 0; i < records; i++ {
		all[fmt.Sprintf("k%08d", i)] = []byte(fmt.Sprintf("value-%d", i))
	}
	store := newClaudeDurableStore(all)
	writer := claudeWriterOn(t, store)
	last := fmt.Sprintf("k%08d", records-1)

	measure := func(name string, run func()) {
		before := store.recordsRead()
		run()
		require.LessOrEqual(t, store.recordsRead()-before, int64(1), name)
	}
	measure("present writer near the end", func() {
		require.NoError(t, writer.VerifyPersistedWriterBatch(0, map[string][]byte{last: all[last]}))
	})
	measure("absent writer after every record", func() {
		require.ErrorIs(t, writer.VerifyPersistedWriterBatch(0, map[string][]byte{"k99999999": []byte("x")}), storage.ErrKeyNotFound)
	})
	middle := fmt.Sprintf("k%08d", records/2)
	measure("explicit removal", func() { require.NoError(t, writer.Remove([]byte(middle))) })
	store.commitDelete(middle)
	measure("rewrite after removal", func() { require.NoError(t, writer.PutInEpoch([]byte(middle), all[middle], 0)) })

	batch := map[string][]byte{}
	for i := records - 8; i < records; i++ {
		key := fmt.Sprintf("k%08d", i)
		batch[key] = all[key]
	}
	before := store.recordsRead()
	require.NoError(t, writer.VerifyPersistedWriterBatch(0, batch))
	require.LessOrEqual(t, store.recordsRead()-before, int64(len(batch)), "a batch reads only its own records")
}
