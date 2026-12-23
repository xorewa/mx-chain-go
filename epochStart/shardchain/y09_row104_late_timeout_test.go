package shardchain

import (
	"testing"
	"time"

	"github.com/multiversx/mx-chain-core-go/data/block"
	"github.com/multiversx/mx-chain-go/process"
	"github.com/multiversx/mx-chain-go/state"
	"github.com/multiversx/mx-chain-go/testscommon"
	"github.com/multiversx/mx-chain-go/testscommon/cache"
	"github.com/stretchr/testify/require"
)

// The data-pool callback has completed its state update before this test checks
// that the upstream unbuffered send is still waiting for a receiver. The test
// then drains the notification so it does not leave a blocked goroutine behind.
func TestY09Row104UpstreamLatePoolCallbacksWaitForReceiverAfterTimeout(t *testing.T) {
	t.Run("peer miniblock", func(t *testing.T) {
		args := createDefaultArguments()
		pool := cache.NewCacherStub()
		var onAdded func([]byte, interface{})
		pool.RegisterHandlerCalled = func(fn func([]byte, interface{})) { onAdded = fn }
		args.MiniBlocksPool = pool
		syncer, err := NewPeerMiniBlockSyncer(args)
		require.NoError(t, err)
		require.NotNil(t, onAdded, "the production constructor registers this pool handler")
		syncer.initMiniBlocks()
		syncer.mapAllPeerMiniBlocks["late-peer"] = nil
		missing, err := syncer.retrieveMissingMiniBlocks()
		require.ErrorIs(t, err, process.ErrTimeIsOut)
		require.Equal(t, [][]byte{[]byte("late-peer")}, missing)

		done := make(chan struct{})
		go func() {
			onAdded([]byte("late-peer"), &block.MiniBlock{Type: block.PeerBlock})
			close(done)
		}()
		require.Eventually(t, func() bool {
			syncer.mutMiniBlocksForBlock.RLock()
			defer syncer.mutMiniBlocksForBlock.RUnlock()
			return syncer.numMissingPeerMiniBlocks == 0
		}, time.Second, 5*time.Millisecond, "the late callback reached the completion send")
		returnedBeforeDrain := false
		select {
		case <-done:
			returnedBeforeDrain = true
		case <-time.After(50 * time.Millisecond):
		}
		select {
		case <-syncer.chRcvAllMiniBlocks:
		case <-time.After(time.Second):
			t.Fatal("late completion was not sent")
		}
		select {
		case <-done:
		case <-time.After(time.Second):
			t.Fatal("pool callback did not finish after the explicit drain")
		}
		require.False(t, returnedBeforeDrain, "upstream callback waits after its waiter timed out")
		t.Logf("Y09_ROW104 miniblock returned_before_drain=%t", returnedBeforeDrain)
	})

	t.Run("validator info", func(t *testing.T) {
		args := createDefaultArguments()
		pool := testscommon.NewShardedDataStub()
		var onAdded func([]byte, interface{})
		pool.RegisterOnAddedCalled = func(fn func([]byte, interface{})) { onAdded = fn }
		args.ValidatorsInfoPool = pool
		syncer, err := NewPeerMiniBlockSyncer(args)
		require.NoError(t, err)
		require.NotNil(t, onAdded, "the production constructor registers this pool handler")
		syncer.initValidatorsInfo()
		syncer.mapAllValidatorsInfo["late-validator"] = nil
		missing, err := syncer.retrieveMissingValidatorsInfo()
		require.ErrorIs(t, err, process.ErrTimeIsOut)
		require.Equal(t, [][]byte{[]byte("late-validator")}, missing)

		done := make(chan struct{})
		go func() {
			onAdded([]byte("late-validator"), &state.ShardValidatorInfo{PublicKey: []byte("synthetic-validator")})
			close(done)
		}()
		require.Eventually(t, func() bool {
			syncer.mutValidatorsInfoForBlock.RLock()
			defer syncer.mutValidatorsInfoForBlock.RUnlock()
			return syncer.numMissingValidatorsInfo == 0
		}, time.Second, 5*time.Millisecond, "the late callback reached the completion send")
		returnedBeforeDrain := false
		select {
		case <-done:
			returnedBeforeDrain = true
		case <-time.After(50 * time.Millisecond):
		}
		select {
		case <-syncer.chRcvAllValidatorsInfo:
		case <-time.After(time.Second):
			t.Fatal("late completion was not sent")
		}
		select {
		case <-done:
		case <-time.After(time.Second):
			t.Fatal("pool callback did not finish after the explicit drain")
		}
		require.False(t, returnedBeforeDrain, "upstream callback waits after its waiter timed out")
		t.Logf("Y09_ROW104 validator_info returned_before_drain=%t", returnedBeforeDrain)
	})
}

// A new batch gets a new channel. Upstream sends the final-item notification
// synchronously, so each callback finishes only after that channel is read.
func TestY09Row104UpstreamCompletionNotificationsStayBatchScoped(t *testing.T) {
	t.Run("peer miniblocks", func(t *testing.T) {
		syncer, err := NewPeerMiniBlockSyncer(createDefaultArguments())
		require.NoError(t, err)
		var previous chan struct{}
		for i := 0; i < 2; i++ {
			syncer.initMiniBlocks()
			syncer.mutMiniBlocksForBlock.Lock()
			ch := syncer.chRcvAllMiniBlocks
			syncer.mapAllPeerMiniBlocks["ordinary"] = nil
			syncer.numMissingPeerMiniBlocks = 1
			syncer.mutMiniBlocksForBlock.Unlock()
			require.True(t, ch != previous)

			mb := &block.MiniBlock{Type: block.PeerBlock}
			done := make(chan struct{})
			go func() {
				syncer.receivedMiniBlock([]byte("ordinary"), mb)
				close(done)
			}()
			awaitY09Row104UpstreamCompletion(t, done, ch)

			syncer.mutMiniBlocksForBlock.RLock()
			stored, missing := syncer.mapAllPeerMiniBlocks["ordinary"], syncer.numMissingPeerMiniBlocks
			syncer.mutMiniBlocksForBlock.RUnlock()
			require.Same(t, mb, stored)
			require.Zero(t, missing)
			previous = ch
		}
	})

	t.Run("validator info", func(t *testing.T) {
		syncer, err := NewPeerMiniBlockSyncer(createDefaultArguments())
		require.NoError(t, err)
		var previous chan struct{}
		for i := 0; i < 2; i++ {
			syncer.initValidatorsInfo()
			syncer.mutValidatorsInfoForBlock.Lock()
			ch := syncer.chRcvAllValidatorsInfo
			syncer.mapAllValidatorsInfo["ordinary"] = nil
			syncer.numMissingValidatorsInfo = 1
			syncer.mutValidatorsInfoForBlock.Unlock()
			require.True(t, ch != previous)

			info := &state.ShardValidatorInfo{}
			done := make(chan struct{})
			go func() {
				syncer.receivedValidatorInfo([]byte("ordinary"), info)
				close(done)
			}()
			awaitY09Row104UpstreamCompletion(t, done, ch)

			syncer.mutValidatorsInfoForBlock.RLock()
			stored, missing := syncer.mapAllValidatorsInfo["ordinary"], syncer.numMissingValidatorsInfo
			syncer.mutValidatorsInfoForBlock.RUnlock()
			require.Same(t, info, stored)
			require.Zero(t, missing)
			previous = ch
		}
	})
}

func awaitY09Row104UpstreamCompletion(t *testing.T, done <-chan struct{}, notification <-chan struct{}) {
	t.Helper()
	select {
	case <-done:
		t.Fatal("upstream callback returned before its unbuffered notification was received")
	case <-time.After(50 * time.Millisecond):
	}
	select {
	case <-notification:
	case <-time.After(2 * time.Second):
		t.Fatal("upstream completion notification missing")
	}
	select {
	case <-done:
	case <-time.After(2 * time.Second):
		t.Fatal("upstream callback did not return after its notification was received")
	}
	select {
	case <-notification:
		t.Fatal("duplicate upstream completion notification")
	default:
	}
}
