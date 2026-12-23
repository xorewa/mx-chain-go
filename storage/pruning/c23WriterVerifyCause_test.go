package pruning_test

import (
	"errors"
	"testing"

	"github.com/multiversx/mx-chain-go/storage"
	"github.com/multiversx/mx-chain-go/storage/pruning"
	"github.com/stretchr/testify/require"
)

// C23 A1: every unproven batch stays storage.ErrKeyNotFound. A failed
// committed read also carries storage.ErrPersisterAccess with its cause, and
// unfenced other committed bytes carry ErrDRWAWriterRecordMismatch; an absent
// record and a fenced removal carry neither.
func TestC23WriterVerifyKeepsTheCause(t *testing.T) {
	key, raw := "writer", []byte("committed value")

	t.Run("absent record", func(t *testing.T) {
		writer := claudeWriterOn(t, newClaudeDurableStore(map[string][]byte{}))
		err := writer.VerifyPersistedWriterBatch(0, map[string][]byte{key: raw})
		require.ErrorIs(t, err, storage.ErrKeyNotFound)
		require.NotErrorIs(t, err, storage.ErrPersisterAccess)
		require.NotErrorIs(t, err, pruning.ErrDRWAWriterRecordMismatch)
	})
	t.Run("committed read fails", func(t *testing.T) {
		store := newClaudeDurableStore(map[string][]byte{key: raw})
		writer := claudeWriterOn(t, store)
		readErr := errors.New("labelled synthetic committed store fault")
		store.readErr.Store(&readErr)
		err := writer.VerifyPersistedWriterBatch(0, map[string][]byte{key: raw})
		require.ErrorIs(t, err, storage.ErrKeyNotFound)
		require.ErrorIs(t, err, storage.ErrPersisterAccess)
		require.ErrorIs(t, err, readErr)
		require.NotErrorIs(t, err, pruning.ErrDRWAWriterRecordMismatch)
	})
	t.Run("other committed bytes", func(t *testing.T) {
		writer := claudeWriterOn(t, newClaudeDurableStore(map[string][]byte{key: raw}))
		err := writer.VerifyPersistedWriterBatch(0, map[string][]byte{key: []byte("other bytes")})
		require.ErrorIs(t, err, storage.ErrKeyNotFound)
		require.ErrorIs(t, err, pruning.ErrDRWAWriterRecordMismatch)
		require.NotErrorIs(t, err, storage.ErrPersisterAccess)
		require.NoError(t, writer.VerifyPersistedWriterBatch(0, map[string][]byte{key: raw}))
	})
	t.Run("fenced removal is not a mismatch", func(t *testing.T) {
		_, writer, fenced, _ := claudeFencedWriter(t)
		err := writer.VerifyPersistedWriterBatch(0, map[string][]byte{fenced: []byte("other bytes")})
		require.ErrorIs(t, err, storage.ErrKeyNotFound)
		require.NotErrorIs(t, err, pruning.ErrDRWAWriterRecordMismatch)
	})
}
