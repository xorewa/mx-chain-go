package poolsCleaner

import (
	"testing"
	"time"

	"github.com/multiversx/mx-chain-core-go/data/block"
	"github.com/multiversx/mx-chain-go/common"
	"github.com/multiversx/mx-chain-go/testscommon/cache"
	"github.com/stretchr/testify/require"
)

func TestDRWAOriginalGenerationPoolCleanerFencesCopiedCallback(t *testing.T) {
	var work common.StartupWork
	var copied func([]byte, interface{})
	args := createMockArgMiniBlocksPoolsCleaner()
	args.StartupWork = &work
	args.MiniblocksPool = &cache.CacherStub{RegisterHandlerCalled: func(callback func([]byte, interface{})) { copied = callback }}
	cleaner, err := NewMiniBlocksPoolsCleaner(args)
	require.NoError(t, err)
	require.NotNil(t, copied)
	cleaner.StartCleaning()
	defer func() {
		work.Fence()
		require.NoError(t, cleaner.Close())
		work.Wait()
	}()
	value := &block.MiniBlock{SenderShardID: 1, ReceiverShardID: 0}
	copied([]byte("admitted"), value)
	work.Fence()
	require.NoError(t, cleaner.Close())
	work.Wait()
	copied([]byte("late"), value)
	require.Contains(t, cleaner.mapMiniBlocksRounds, "admitted")
	require.NotContains(t, cleaner.mapMiniBlocksRounds, "late")
}

func TestDRWAOriginalGenerationTransactionCleanerJoinsOnClose(t *testing.T) {
	var work common.StartupWork
	args := createMockArgTxsPoolsCleaner()
	args.StartupWork = &work
	cleaner, err := NewTxsPoolsCleaner(args)
	require.NoError(t, err)
	cleaner.StartCleaning()
	t.Cleanup(func() {
		work.Fence()
		require.NoError(t, cleaner.Close())
	})

	require.NotNil(t, cleaner.cancelFunc)
	cleaner.StartCleaning()
	require.True(t, cleaner.isCleaningRoutineRunning)
	work.Fence()
	require.NoError(t, cleaner.Close())
	require.False(t, cleaner.isCleaningRoutineRunning)

	done := make(chan struct{})
	go func() {
		work.Wait()
		close(done)
	}()
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("closing the cleaner must stop the original admitted worker")
	}
}
