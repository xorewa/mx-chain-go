package shardchain

import (
	"context"
	"sync"
	"testing"
	"testing/synctest"
	"time"

	"github.com/multiversx/mx-chain-core-go/core"
	"github.com/multiversx/mx-chain-go/common"
	"github.com/multiversx/mx-chain-go/testscommon"
	"github.com/stretchr/testify/require"
)

func TestDRWAOriginalGenerationDrainsEpochRecoveryRequests(t *testing.T) {
	var work common.StartupWork
	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)
	miniBlocks := make(chan [][]byte, 1)
	validators := make(chan [][]byte, 1)
	release := make(chan struct{})
	releaseRequests := sync.OnceFunc(func() { close(release) })
	defer releaseRequests()
	recovery := &trigger{
		startupWork:              &work,
		cancelFunc:               cancel,
		mapMissingMiniBlocks:     map[string]uint32{"missing miniblock": 2},
		mapMissingValidatorsInfo: map[string]uint32{"missing validator": 2},
		requestHandler: &testscommon.RequestHandlerStub{
			RequestMiniBlocksHandlerCalled: func(shard uint32, hashes [][]byte) {
				if shard != core.MetachainShardId {
					t.Errorf("miniblock requests went to shard %d", shard)
				}
				miniBlocks <- hashes
				<-release
			},
			RequestValidatorsInfoCalled: func(hashes [][]byte) { validators <- hashes; <-release },
		},
	}
	require.True(t, work.Go(func() { recovery.requestMissingMiniBlocks(ctx) }))
	require.True(t, work.Go(func() { recovery.requestMissingValidatorsInfo(ctx) }))
	for _, request := range []struct {
		calls <-chan [][]byte
		want  string
	}{{miniBlocks, "missing miniblock"}, {validators, "missing validator"}} {
		select {
		case hashes := <-request.calls:
			require.Equal(t, [][]byte{[]byte(request.want)}, hashes)
		case <-time.After(5 * time.Second):
			t.Fatalf("missing request for %s", request.want)
		}
	}
	work.Fence()
	require.NoError(t, recovery.Close())
	joined := make(chan struct{})
	go func() { work.Wait(); close(joined) }()
	select {
	case <-joined:
		t.Fatal("startup drained while the requests were still admitted")
	default:
	}
	// Releasing the two requests lets the cleanup join them independently of
	// the stopped trigger timers.
	releaseRequests()
	select {
	case <-joined:
	case <-time.After(5 * time.Second):
		t.Fatal("trigger and admitted requests failed to join")
	}
}

func TestDRWAOriginalGenerationWatchdogRequestsOnlyBeforeFence(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		var work common.StartupWork
		requested := make(chan uint32, 2)
		watchdog := &trigger{
			epoch:       5,
			startupWork: &work,
			requestHandler: &testscommon.RequestHandlerStub{
				RequestStartOfEpochMetaBlockCalled: func(epoch uint32) { requested <- epoch },
			},
		}
		watchdog.handleWatchdogTimeout()
		work.Fence()
		work.Wait()
		require.Len(t, requested, 1)
		require.Equal(t, uint32(6), <-requested)

		watchdog.handleWatchdogTimeout()
		synctest.Wait()
		require.Empty(t, requested)
	})
}
