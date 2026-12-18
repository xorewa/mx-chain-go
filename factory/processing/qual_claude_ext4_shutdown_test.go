package processing

import (
	"testing"
	"time"

	"github.com/multiversx/mx-chain-go/dataRetriever"
	"github.com/multiversx/mx-chain-go/vm"
	"github.com/stretchr/testify/require"
	"github.com/syndtr/goleveldb/leveldb"
)

// EXT-4 second trigger (live runs a and b, validator14 at shuffle-out): a
// block commit admitted before the shuffle-out is still saving when the old
// instance closes its components; its execution-result capture reaches the
// DRWA history after storage closed ("leveldb: closed"), continuity is
// revoked through the closed-store route and the restart is refused.
// Shutdown order modelled: process components close, then storage closes.
func TestClaudeExt4ShuffleOutInFlightCommitKeepsContinuity(t *testing.T) {
	dir := t.TempDir()
	n, err := claudeExt4Open(t, dir, true)
	require.NoError(t, err)
	h := claudeExt4Shard(t, 2, 304)
	n.save(h, claudeExt4Proof(t, h, 0x0f))

	release := claudeExt4AdmitBlockWork(t, n)
	proceed, committed := make(chan struct{}), make(chan struct{})
	go func() {
		defer close(committed)
		<-proceed
		// The in-flight commit's execution-result save (capture, then native write).
		n.observe(dataRetriever.ExecutionResultsUnit, h.header, h.hash, claudeExt4Result(t, h, 1))
		release()
	}()
	closed := make(chan struct{})
	go func() {
		defer close(closed)
		claudeExt4CloseProcessComponents(t, n)
		_ = n.chain.CloseAll()
	}()
	claudeExt4AwaitCloseStarted(t, n, closed)
	close(proceed)
	<-committed
	<-closed

	n, err = claudeExt4OpenEntries(t, dir, false, 4096)
	require.NoError(t, err, "the shuffle restart after an in-flight commit must be admitted")
	defer n.close()
	got, err := n.e.windowStore.read(dataRetriever.ExecutionResultsUnit, h.hash, nil)
	require.NoError(t, err)
	require.Equal(t, claudeExt4Result(t, h, 1), got)
}

// Bounded wait: admitted work that does not finish within the bound does not
// hang shutdown. Closing proceeds as before; the late capture is refused and
// revokes continuity (fail closed), and the restart is refused.
func TestClaudeExt4ShutdownDrainBoundFallsBackToRevocation(t *testing.T) {
	previous := drwaNativeSaveDrainBound
	drwaNativeSaveDrainBound = 20 * time.Millisecond
	defer func() { drwaNativeSaveDrainBound = previous }()
	dir := t.TempDir()
	n, err := claudeExt4Open(t, dir, true)
	require.NoError(t, err)
	h := claudeExt4Shard(t, 2, 400)
	n.save(h, claudeExt4Proof(t, h, 0x0f))
	release := claudeExt4AdmitBlockWork(t, n)

	start := time.Now()
	out := claudeExt4CaptureLog(t, func() { claudeExt4CloseProcessComponents(t, n) })
	require.Less(t, time.Since(start), 5*time.Second)
	require.Contains(t, out, "DRWA native saves did not finish before storage close")
	_ = n.chain.CloseAll()
	n.observe(dataRetriever.ExecutionResultsUnit, h.header, h.hash, claudeExt4Result(t, h, 1))
	release()
	require.ErrorIs(t, n.e.windowFault, leveldb.ErrClosed)
	require.True(t, n.e.windowRevoked)
	_, err = claudeExt4OpenEntries(t, dir, false, 4096)
	require.ErrorIs(t, err, errNativeWindowContinuity)
}

func TestClaudeExt4NativeSaveGate(t *testing.T) {
	n, err := claudeExt4Open(t, t.TempDir(), true)
	require.NoError(t, err)
	defer n.close()
	select {
	case <-n.e.closeNativeSaves():
	default:
		t.Fatal("idle owner closes at once")
	}
	_, err = n.e.EnterNativeSave()
	require.ErrorIs(t, err, errNativeSavesClosing)
	require.ErrorIs(t, err, vm.ErrDRWAExecution)

	m, err := claudeExt4Open(t, t.TempDir(), true)
	require.NoError(t, err)
	defer m.close()
	first, err := m.e.EnterNativeSave()
	require.NoError(t, err)
	second, err := m.e.EnterNativeSave()
	require.NoError(t, err)
	first()
	first()
	idle := m.e.closeNativeSaves()
	require.True(t, idle == m.e.closeNativeSaves(), "a repeated close waits for the same admitted work")
	select {
	case <-idle:
		t.Fatal("admitted work is still saving")
	default:
	}
	second()
	select {
	case <-idle:
	case <-time.After(5 * time.Second):
		t.Fatal("the last release must signal idle")
	}

	pc := &processComponents{}
	pc.closeDRWANativeSaves()
	require.Nil(t, (&processComponentsFactory{}).drwaNativeSaveCloser())
	require.Same(t, m.e, (&processComponentsFactory{drwaNativeSaves: m.e}).drwaNativeSaveCloser())
}
