package processing

import (
	"bytes"
	"errors"
	"testing"

	"github.com/multiversx/mx-chain-core-go/hashing/blake2b"
	"github.com/multiversx/mx-chain-go/process/drwa"
	"github.com/multiversx/mx-chain-go/testscommon"
	"github.com/stretchr/testify/require"
)

func TestQualX64R50InitialCursorRejectsOversizeCorruptionAndStoreFailure(t *testing.T) {
	hasher := blake2b.NewBlake2b()
	retention, err := newDRWAFinalityEvidenceRetention(testscommon.CreateMemUnit(), hasher.Size(), 20, 8192, true)
	require.NoError(t, err)
	evidence := &drwaFinalityEvidence{hasher: hasher, retention: retention}
	cursor := &initialNativeHistoryCursor{Version: 1, Mode: initialNativeCanonical,
		Binding: hasher.Compute("binding"), Next: hasher.Compute("next"),
		CarriedDigest: hasher.Compute("carried")}
	require.NoError(t, evidence.saveInitialNativeCursor(cursor))
	loaded, err := evidence.loadInitialNativeCursor()
	require.NoError(t, err)
	require.True(t, sameInitialNativeCursor(cursor, loaded))
	key := initialNativeCursorStoreKey(initialNativeCanonical)
	original, err := retention.store.Get(key)
	require.NoError(t, err)

	tooLarge := *cursor
	tooLarge.Next = bytes.Repeat([]byte{7}, evidence.initialNativeCursorMaxBytes()+1)
	_, err = evidence.initialNativeCursorDigest(&tooLarge)
	require.ErrorIs(t, err, drwa.ErrFinalityImport)
	require.ErrorIs(t, evidence.saveInitialNativeCursor(&tooLarge), drwa.ErrFinalityImport,
		"oversize progress cannot overwrite an authenticated checkpoint")
	kept, err := retention.store.Get(key)
	require.NoError(t, err)
	require.Equal(t, original, kept)

	require.NoError(t, retention.store.Put(key, []byte("not a cursor")))
	loaded, err = evidence.loadInitialNativeCursor()
	require.ErrorIs(t, err, drwa.ErrFinalityImport)
	require.Nil(t, loaded)
	require.NoError(t, retention.store.Put(key, original))

	failure := errors.New("retained cursor storage unavailable")
	store := retention.store
	retention.store = &x64R50PendingStoreFault{Storer: store, failure: failure}
	loaded, err = evidence.loadInitialNativeCursor()
	require.ErrorIs(t, err, drwa.ErrFinalityImport)
	require.Nil(t, loaded)
	require.ErrorIs(t, evidence.saveInitialNativeCursor(cursor), failure)
	retention.store = store
	loaded, err = evidence.loadInitialNativeCursor()
	require.NoError(t, err)
	require.True(t, sameInitialNativeCursor(cursor, loaded), "storage failure leaves the prior checkpoint intact")
}
