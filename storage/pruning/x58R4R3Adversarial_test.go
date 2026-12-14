package pruning_test

import (
	"sync"
	"testing"

	"github.com/multiversx/mx-chain-go/storage"
	"github.com/multiversx/mx-chain-go/storage/pruning"
	"github.com/stretchr/testify/require"
	goleveldb "github.com/syndtr/goleveldb/leveldb"
)

// Models a SerialDB timer swapping an old Put batch into the process-loop
// handoff before Remove and replacement Put enter the next, still-buffered batch.
func TestX53R3R2OldHandoffPutCannotProveRemovedWriter(t *testing.T) {
	key := []byte("writer")
	old, replacement := []byte("old writer"), []byte("replacement writer")
	store := newClaudeDurableStore(nil)
	var mu sync.Mutex
	var operations []string
	store.PersisterStub.PutCalled = func(k, v []byte) error {
		mu.Lock()
		operations = append(operations, "put:"+string(v))
		mu.Unlock()
		return nil
	}
	store.PersisterStub.RemoveCalled = func(k []byte) error {
		mu.Lock()
		operations = append(operations, "remove")
		mu.Unlock()
		return nil
	}
	writer := claudeWriterOn(t, store)
	require.NoError(t, writer.PutInEpoch(key, old, 0))
	// The timer can now swap the first Put batch, but its LevelDB Write has
	// not yet completed. The removal and replacement enter the next batch.
	require.NoError(t, writer.Remove(key))
	require.NoError(t, writer.PutInEpoch(key, replacement, 0))
	mu.Lock()
	got := append([]string(nil), operations...)
	mu.Unlock()
	require.Equal(t, []string{"put:old writer", "remove", "put:replacement writer"}, got)
	store.commitPut(string(key), old) // only the earlier handoff commits
	require.ErrorIs(t, writer.VerifyPersistedWriterBatch(0, map[string][]byte{string(key): old}), storage.ErrKeyNotFound,
		"the issued removal must still fence the old batch's late commit")
}

func TestX53R3R2ArrayBaseLayoutFailsClosed(t *testing.T) {
	payload := [1]int{1}
	foreign := &struct{ baseLevelDb *[1]int }{baseLevelDb: &payload}
	require.NotPanics(t, func() {
		require.Nil(t, pruning.DRWALevelDBCommittedReader(foreign))
	})
	// A field-compatible foreign type must also be refused.
	shape := &struct {
		baseLevelDb *struct {
			mutDb sync.RWMutex
			db    *goleveldb.DB
		}
	}{}
	require.Nil(t, pruning.DRWALevelDBCommittedReader(shape))
}
