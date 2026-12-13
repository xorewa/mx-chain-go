package track

import (
	"sync"
	"testing"
	"time"

	"github.com/multiversx/mx-chain-core-go/data"
	"github.com/multiversx/mx-chain-core-go/data/block"
	"github.com/multiversx/mx-chain-go/common"
	"github.com/stretchr/testify/require"
)

func TestDRWAOriginalGenerationDrainsPendingShardNotification(t *testing.T) {
	var work common.StartupWork
	notifier, err := NewBlockNotifier()
	require.NoError(t, err)
	notifier.startupWork = &work
	tracker := &shardBlockTrack{baseBlockTrack: &baseBlockTrack{
		startupWork: &work, selfNotarizedFromCrossHeadersNotifier: notifier,
	}}

	received := make(chan string, 2)
	release := make(chan struct{})
	releaseHandler := sync.OnceFunc(func() { close(release) })
	t.Cleanup(func() {
		releaseHandler()
		tracker.pendingNotifications.Wait()
	})
	notifier.RegisterHandler(func(_ uint32, _ []data.HeaderHandler, hashes [][]byte) {
		received <- string(hashes[0])
		<-release
	})
	tracker.notifyPendingSelfHeader(&block.Header{Nonce: 8}, &pendingSelfHeader{nonce: 8, hash: []byte("admitted")})
	select {
	case hash := <-received:
		require.Equal(t, "admitted", hash)
	case <-time.After(5 * time.Second):
		t.Fatal("admitted notification never reached its subscriber")
	}

	work.Fence()
	tracker.notifyPendingSelfHeader(&block.Header{Nonce: 9}, &pendingSelfHeader{nonce: 9, hash: []byte("late")})
	drained := make(chan struct{})
	go func() { work.Wait(); close(drained) }()
	select {
	case <-drained:
		t.Error("startup drained while an admitted subscriber was still active")
	case hash := <-received:
		t.Errorf("late notification reached the subscriber with hash %q", hash)
	case <-time.After(30 * time.Millisecond):
	}
	releaseHandler()
	select {
	case <-drained:
	case <-time.After(5 * time.Second):
		t.Fatal("startup did not join its released notification")
	}
	tracker.pendingNotifications.Wait()
	require.Empty(t, received)
}
