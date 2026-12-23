package pruning_test

import (
	"testing"
	"time"

	"github.com/multiversx/mx-chain-go/storage"
	"github.com/multiversx/mx-chain-go/storage/database"
	"github.com/multiversx/mx-chain-go/storage/mock"
	"github.com/multiversx/mx-chain-go/storage/pruning"
	"github.com/stretchr/testify/require"
	goleveldb "github.com/syndtr/goleveldb/leveldb"
)

// Y21 audit of 1a1725cc2bc4 (H1, probe y21_audit_closed_writer) and C30 audit
// L1: a closed or closing store is one access fault of this node, whichever
// entry point sees it, never an absent committed record. The batch stays
// unproven (storage.ErrKeyNotFound), carries storage.ErrPersisterAccess, and
// names the closing database storage.ErrDBIsClosed only.
func TestC23WriterClosedIsAccessFault(t *testing.T) {
	key, raw := "writer", []byte("committed value")
	requireAccess := func(t *testing.T, err error, closing bool) {
		t.Helper()
		require.ErrorIs(t, err, storage.ErrKeyNotFound)
		require.ErrorIs(t, err, storage.ErrPersisterAccess, "this node's store fault, not absent committed history")
		require.NotErrorIs(t, err, storage.ErrPersisterNotFoundForEpoch)
		require.NotErrorIs(t, err, pruning.ErrDRWAWriterRecordMismatch)
		if closing {
			require.ErrorIs(t, err, storage.ErrDBIsClosed)
			require.NotErrorIs(t, err, goleveldb.ErrClosed, "the DRWA history store's confined sentinel is not carried")
		}
	}
	t.Run("closed writer", func(t *testing.T) {
		writer := claudeWriterOn(t, newClaudeDurableStore(map[string][]byte{key: raw}))
		require.NoError(t, writer.VerifyPersistedWriterBatch(0, map[string][]byte{key: raw}))
		require.NoError(t, writer.Close())
		requireAccess(t, writer.VerifyPersistedWriterBatch(0, map[string][]byte{key: raw}), true)
	})
	t.Run("committed read of a closed database", func(t *testing.T) {
		store := newClaudeDurableStore(map[string][]byte{key: raw})
		writer := claudeWriterOn(t, store)
		closed := storage.ErrDBIsClosed
		store.readErr.Store(&closed)
		requireAccess(t, writer.VerifyPersistedWriterBatch(0, map[string][]byte{key: raw}), true)
	})
	t.Run("database closed during the committed read", func(t *testing.T) {
		store := newClaudeDurableStore(map[string][]byte{key: raw})
		writer := claudeWriterOn(t, store)
		closing := goleveldb.ErrClosed
		store.readErr.Store(&closing)
		requireAccess(t, writer.VerifyPersistedWriterBatch(0, map[string][]byte{key: raw}), true)
	})
	t.Run("real LevelDB handle already closed", func(t *testing.T) {
		db, err := database.NewSerialDB(t.TempDir(), 30, 1, 10, 0)
		require.NoError(t, err)
		args := getDefaultArgs()
		args.PruningEnabled = false
		args.PersisterFactory = &mock.PersisterFactoryStub{CreateCalled: func(string) (storage.Persister, error) { return db, nil }}
		writer, err := pruning.NewDRWAWriterStorer(args, false, 0)
		require.NoError(t, err)
		t.Cleanup(func() { _ = writer.Close() })
		require.NoError(t, db.Close(), "the native database closes below the open writer")
		requireAccess(t, writer.VerifyPersistedWriterBatch(0, map[string][]byte{key: raw}), true)
	})
	t.Run("layout without a committed reader", func(t *testing.T) {
		writer, err := pruning.NewDRWAWriterStorer(getDefaultArgs(), false, 0)
		require.NoError(t, err)
		t.Cleanup(func() { _ = writer.Close() })
		requireAccess(t, writer.VerifyPersistedWriterBatch(0, map[string][]byte{key: raw}), false)
	})
}

// An epoch that the native store no longer holds is absent history, named
// storage.ErrPersisterNotFoundForEpoch, never an access fault.
func TestC23WriterAbsentEpochIsNotHeld(t *testing.T) {
	writer, err := pruning.NewDRWAWriterStorer(getDefaultArgs(), false, 0)
	require.NoError(t, err)
	t.Cleanup(func() { _ = writer.Close() })
	err = writer.VerifyPersistedWriterBatch(99, map[string][]byte{"writer": []byte("committed value")})
	require.ErrorIs(t, err, storage.ErrKeyNotFound)
	require.ErrorIs(t, err, storage.ErrPersisterNotFoundForEpoch)
	require.NotErrorIs(t, err, storage.ErrPersisterAccess)
}

// C30 audit L2: a batch with one absent and one changed record is a mismatch
// on every attempt, whichever key the map yields first.
func TestC23WriterBatchClassIsDeterministic(t *testing.T) {
	for _, absentFirst := range []bool{true, false} {
		absent, changed := "b-changed", "a-absent"
		if absentFirst {
			absent, changed = "a-absent", "b-changed"
		}
		store := newClaudeDurableStore(map[string][]byte{changed: []byte("other committed bytes")})
		writer := claudeWriterOn(t, store)
		expected := map[string][]byte{absent: []byte("absent record"), changed: []byte("expected record")}
		for attempt := 0; attempt < 32; attempt++ {
			err := writer.VerifyPersistedWriterBatch(0, expected)
			require.ErrorIs(t, err, storage.ErrKeyNotFound)
			require.ErrorIs(t, err, pruning.ErrDRWAWriterRecordMismatch, "absent first %v, attempt %d", absentFirst, attempt)
		}
	}
}

// C30 audit L3 (mutant I): other committed bytes read while the writer
// revision changes are unproven, not a mismatch: the read may have raced a
// replacement.
func TestC23WriterChangedRevisionIsUnprovenNotMismatch(t *testing.T) {
	key := "writer"
	store := newClaudeDurableStore(map[string][]byte{key: []byte("other committed bytes")})
	writer := claudeWriterOn(t, store)
	expected := map[string][]byte{key: []byte("expected record")}
	require.ErrorIs(t, writer.VerifyPersistedWriterBatch(0, expected), pruning.ErrDRWAWriterRecordMismatch, "unchanged revision")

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
	writer.AdvanceDRWAWriterRevisionForTest()
	close(store.resume)
	err := <-verification
	require.ErrorIs(t, err, storage.ErrKeyNotFound)
	require.NotErrorIs(t, err, pruning.ErrDRWAWriterRecordMismatch, "a changed revision proves nothing")
	require.NotErrorIs(t, err, storage.ErrPersisterAccess)
}
