package shardchain

import (
	"testing"
	"time"

	"github.com/multiversx/mx-chain-core-go/data/block"
	"github.com/multiversx/mx-chain-go/testscommon/cache"
	"github.com/stretchr/testify/require"
)

func TestY15R5OrdinaryLatePeerMiniBlockCallback(t *testing.T) {
	args := createDefaultArguments()
	pool := cache.NewCacherStub()
	var onAdded func([]byte, interface{})
	pool.RegisterHandlerCalled = func(fn func([]byte, interface{})) { onAdded = fn }
	args.MiniBlocksPool = pool
	syncer, err := NewPeerMiniBlockSyncer(args)
	require.NoError(t, err)
	require.NotNil(t, onAdded)
	syncer.initMiniBlocks()
	syncer.mutMiniBlocksForBlock.Lock()
	syncer.mapAllPeerMiniBlocks["ordinary-peer"] = nil
	syncer.numMissingPeerMiniBlocks = 1
	syncer.mutMiniBlocksForBlock.Unlock()
	done := make(chan struct{})
	go func() { onAdded([]byte("ordinary-peer"), &block.MiniBlock{Type: block.PeerBlock}); close(done) }()
	returnedBeforeWaiter := false
	select {
	case <-done:
		returnedBeforeWaiter = true
	case <-time.After(200 * time.Millisecond):
	}
	select {
	case <-syncer.chRcvAllMiniBlocks:
	case <-time.After(time.Second):
		t.Fatal("ordinary peer miniblock completion notification missing")
	}
	select {
	case <-done:
	case <-time.After(time.Second):
		t.Fatal("registered callback remained blocked after waiter")
	}
	require.Equal(t, uint32(0), syncer.numMissingPeerMiniBlocks)
	t.Logf("Y15_R5_LATE_PEER returned_before_waiter=%t missing=%d", returnedBeforeWaiter, syncer.numMissingPeerMiniBlocks)
}
