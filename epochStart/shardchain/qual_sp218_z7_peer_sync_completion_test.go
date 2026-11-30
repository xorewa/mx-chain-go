package shardchain

import (
	"testing"
	"time"

	"github.com/multiversx/mx-chain-core-go/data/block"
	"github.com/multiversx/mx-chain-go/state"
	"github.com/stretchr/testify/require"
)

// Normal completion notifications are recorded once and belong to the
// ordinary batch which produced them, including successive completed batches.
func TestQualSP218Z7PeerSyncCompletionNotifications(t *testing.T) {
	t.Run("peer mini blocks", func(t *testing.T) {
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
			awaitZ7PeerCompletion(t, done, ch)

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
			awaitZ7PeerCompletion(t, done, ch)

			syncer.mutValidatorsInfoForBlock.RLock()
			stored, missing := syncer.mapAllValidatorsInfo["ordinary"], syncer.numMissingValidatorsInfo
			syncer.mutValidatorsInfoForBlock.RUnlock()
			require.Same(t, info, stored)
			require.Zero(t, missing)
			previous = ch
		}
	})
}

func awaitZ7PeerCompletion(t *testing.T, done <-chan struct{}, notification <-chan struct{}) {
	t.Helper()
	select {
	case <-done:
	case <-time.After(2 * time.Second):
		t.Fatal("ordinary completion callback did not return")
	}
	select {
	case <-notification:
	default:
		t.Fatal("ordinary completion notification missing")
	}
	select {
	case <-notification:
		t.Fatal("duplicate ordinary completion notification")
	default:
	}
}
