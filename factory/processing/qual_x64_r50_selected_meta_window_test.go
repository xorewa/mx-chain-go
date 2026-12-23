package processing

import (
	"errors"
	"strings"
	"testing"

	"github.com/multiversx/mx-chain-core-go/hashing/blake2b"
	"github.com/multiversx/mx-chain-go/process/drwa"
	"github.com/multiversx/mx-chain-go/storage"
	"github.com/multiversx/mx-chain-go/testscommon"
	"github.com/multiversx/mx-chain-go/vm"
	"github.com/stretchr/testify/require"
)

func TestQualX64R50SelectedMetaWindowCannotTrimInvalidOrUnreservedState(t *testing.T) {
	var absent *selectedMetaContextHistory
	require.ErrorIs(t, absent.trimForAuxiliary(1), drwa.ErrFinalityImport)
	hasher := blake2b.NewBlake2b()
	retention, err := newDRWAFinalityEvidenceRetention(testscommon.CreateMemUnit(), hasher.Size(), 20, 4096, true)
	require.NoError(t, err)
	history := &selectedMetaContextHistory{retention: retention, maxBytes: 4096}
	fitted, err := history.fit(nil, -1)
	require.ErrorIs(t, err, drwa.ErrFinalityImport, "a negative allowance cannot prove a retained window fits")
	require.Nil(t, fitted)
	require.ErrorIs(t, history.trimForAuxiliary(0), drwa.ErrFinalityImport)
	require.ErrorIs(t, history.trimForAuxiliary(history.maxBytes+1), drwa.ErrFinalityImport)

	corrupt := []byte("not a native selected-meta context record")
	require.NoError(t, retention.store.Put([]byte(selectedMetaContextKey), corrupt))
	require.ErrorIs(t, history.trimForAuxiliary(1), drwa.ErrFinalityImport,
		"a replay cursor cannot make room by treating invalid retained context as empty")
	progress := &drwaFinalityEvidence{hasher: hasher, selectedMeta: history}
	cursor := &selectedMetaReplayCursor{Version: 1}
	require.ErrorIs(t, progress.saveReplayCursor(cursor), drwa.ErrFinalityImport,
		"an invalid shared context prevents publishing a replay cursor")
	_, err = retention.store.Get([]byte(selectedMetaReplayKey))
	require.Error(t, err, "refusal cannot leave a published replay checkpoint")
	kept, err := retention.store.Get([]byte(selectedMetaContextKey))
	require.NoError(t, err)
	require.Equal(t, corrupt, kept, "refusal preserves the retained record for inspection")
	require.NoError(t, retention.store.Remove([]byte(selectedMetaContextKey)))
	require.NoError(t, history.trimForAuxiliary(1), "an empty valid context can reserve one byte")
	require.NoError(t, progress.saveReplayCursor(cursor))
	saved, err := retention.store.Get([]byte(selectedMetaReplayKey))
	require.NoError(t, err)
	require.NotEmpty(t, saved)

	originalStore := retention.store
	retention.store = &x64R50RemovalFault{Storer: originalStore, failure: storage.ErrKeyNotFound}
	require.NoError(t, history.trimForAuxiliary(1),
		"a missing context record is already trimmed")
	removalFault := errors.New("selected context removal unavailable")
	retention.store = &x64R50RemovalFault{Storer: originalStore, failure: removalFault}
	trimErr := history.trimForAuxiliary(1)
	require.ErrorIs(t, trimErr, removalFault)
	require.Equal(t, vm.DRWANodeLocal, vm.ClassOfDRWAError(trimErr))
	keptCursor, err := originalStore.Get([]byte(selectedMetaReplayKey))
	require.NoError(t, err)
	require.Equal(t, saved, keptCursor, "failed context removal cannot change the replay cursor")
	retention.store = originalStore

	history.maxBytes = 512
	longCursor := &selectedMetaReplayCursor{Version: 1,
		Completed:        map[string]map[string]bool{strings.Repeat("old meta completion ", 64): {"mini": true}},
		CompletionDigest: make([]byte, hasher.Size())}
	require.NoError(t, progress.saveReplayCursor(longCursor),
		"large completion history fits through the fixed-size digest")
	require.Equal(t, uint32(2), longCursor.Version)
	reopened, err := progress.loadReplayCursor()
	require.NoError(t, err)
	require.Equal(t, uint32(2), reopened.Version)
	require.Empty(t, reopened.Completed, "only the authenticated completion digest persists")
}
