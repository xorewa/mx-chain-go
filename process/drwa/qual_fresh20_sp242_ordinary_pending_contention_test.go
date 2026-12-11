package drwa

import (
	"bytes"
	"sync"
	"sync/atomic"
	"testing"

	"github.com/multiversx/mx-chain-core-go/hashing/blake2b"
	"github.com/stretchr/testify/require"
)

// SP2-42 T40/EXISTING-22 ordinary document staging and contention only.
// The existing generic format-check host supplies no holder authority,
// finality evidence, or regulated route. No promotion is attempted.
func TestQualFresh20SP242OrdinaryPendingContention(t *testing.T) {
	f := qualPendingFinalNew(t)
	candidate := pendingFinalCandidate{
		key:    []byte("fixture/ordinary/concurrent-document"),
		body:   []byte("ordinary document body"),
		origin: []byte("fixture/ordinary/concurrent-origin"),
	}
	framed := qualRecordFrame(candidate.key, make([]byte, 8), nil, candidate.body, candidate.origin)
	digest := blake2b.NewBlake2b().Compute(string(framed))
	f.h.expected = framed

	pendingKey, err := f.r.key("pending", candidate.key)
	require.NoError(t, err)
	itemKey, err := f.r.key("item", candidate.origin, candidate.key)
	require.NoError(t, err)
	readState := func() ([]byte, int) {
		t.Helper()
		root, err := f.s.RootHash()
		require.NoError(t, err)
		return bytes.Clone(root), f.s.JournalLen()
	}
	checkAbsent := func() {
		t.Helper()
		for _, key := range [][]byte{pendingKey, itemKey} {
			got, err := f.r.read(key)
			require.NoError(t, err)
			require.Empty(t, got)
		}
		order, err := f.r.originItems(candidate.origin)
		require.NoError(t, err)
		require.Empty(t, order)
	}
	checkStaged := func() {
		t.Helper()
		got, err := f.r.read(pendingKey)
		require.NoError(t, err)
		require.Equal(t, framed, got)
		item, err := f.r.read(itemKey)
		require.NoError(t, err)
		require.Equal(t, digest, item)
		order, err := f.r.originItems(candidate.origin)
		require.NoError(t, err)
		require.Equal(t, [][]byte{digest}, order)
		final, commitment, err := f.r.final(candidate.key)
		require.NoError(t, err)
		require.Empty(t, final)
		require.Empty(t, commitment)
	}

	checkAbsent()
	before, journal := readState()
	entered, release := make(chan struct{}), make(chan struct{})
	var admissions atomic.Int32
	f.h.hook = func(stage string) {
		if stage == "admit" && admissions.Add(1) == 1 {
			close(entered)
			<-release // Before initialization or any write.
		}
	}
	result := make(chan error, 1)
	var once sync.Once
	unblock := func() { once.Do(func() { close(release) }) }
	go func() {
		defer close(result)
		result <- f.r.stage(candidate)
	}()
	defer func() {
		unblock()
		for range result {
		}
	}()
	select {
	case <-entered:
	case err, ok := <-result:
		t.Fatalf("first ordinary staging returned before admission: %v (result=%t)", err, ok)
	}

	// The original operation owns the journal while its read-only callback
	// waits. The concurrent ordinary retry must not run that callback or
	// alter the original state before the first operation is released.
	require.ErrorIs(t, f.r.stage(candidate), ErrExecutionBusy)
	after, at := readState()
	require.Equal(t, before, after)
	require.Equal(t, journal, at)
	require.Equal(t, int32(1), admissions.Load())
	require.Zero(t, f.h.initializations)
	require.Zero(t, f.h.observations)
	checkAbsent()

	unblock()
	stageErr, ok := <-result
	require.True(t, ok)
	require.NoError(t, stageErr)
	// Synchronize with the goroutine's completion before reading the fixture.
	_, ok = <-result
	require.False(t, ok)
	f.h.hook = nil
	checkStaged()
	require.Equal(t, 1, f.h.initializations)
	require.Zero(t, f.h.observations)

	// The exact retry after completion remains idempotent.
	stagedRoot, stagedJournal := readState()
	require.NotEqual(t, before, stagedRoot)
	require.Greater(t, stagedJournal, journal)
	require.NoError(t, f.r.stage(candidate))
	after, at = readState()
	require.Equal(t, stagedRoot, after)
	require.Equal(t, stagedJournal, at)
	checkStaged()
	require.Equal(t, 1, f.h.initializations)
	require.Zero(t, f.h.observations)
}
