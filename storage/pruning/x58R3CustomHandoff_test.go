package pruning_test

import (
	"testing"

	"github.com/multiversx/mx-chain-go/storage"
	"github.com/multiversx/mx-chain-go/storage/pruning"
	"github.com/stretchr/testify/require"
)

// The custom committed-read interface has no ordered commit watermark.
// An earlier buffered Put can commit after a later removal's commit.
func TestX53R3CustomHandoffRetainsRemovalFence(t *testing.T) {
	key := "writer"
	initial, old, replacement := []byte("initial"), []byte("older pending"), []byte("replacement pending")
	store := newClaudeDurableStore(map[string][]byte{key: initial})
	writer := claudeWriterOn(t, store)
	require.NoError(t, writer.PutInEpoch([]byte(key), old, 0))
	require.NoError(t, writer.Remove([]byte(key)))
	store.commitDelete(key)
	require.NoError(t, writer.PutInEpoch([]byte(key), replacement, 0))
	store.commitPut(key, old)
	require.ErrorIs(t, writer.VerifyPersistedWriterBatch(0, map[string][]byte{key: old}), storage.ErrKeyNotFound,
		"a late older Put cannot restore a removed writer")
}

func TestX58R3CustomFenceSurvivesReplacementAndReopen(t *testing.T) {
	key := []byte("writer")
	replacement := []byte("replacement")
	store := newClaudeDurableStore(map[string][]byte{string(key): []byte("initial")})
	writer := claudeWriterOn(t, store)
	require.NoError(t, writer.Remove(key))
	store.commitDelete(string(key))
	require.NoError(t, writer.PutInEpoch(key, replacement, 0))
	store.commitPut(string(key), replacement)
	expected := map[string][]byte{string(key): replacement}
	require.ErrorIs(t, writer.VerifyPersistedWriterBatch(0, expected), storage.ErrKeyNotFound)
	require.NoError(t, pruning.CloseDRWAWriterEpochForTest(writer, 0))
	require.ErrorIs(t, writer.VerifyPersistedWriterBatch(0, expected), storage.ErrKeyNotFound,
		"reopening an epoch must retain an unordered reader's removal fence")
}
