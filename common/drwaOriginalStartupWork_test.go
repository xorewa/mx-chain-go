package common_test

import (
	"sync"
	"testing"
	"testing/synctest"

	"github.com/multiversx/mx-chain-go/common"
	"github.com/stretchr/testify/require"
)

func TestDRWAOriginalGenerationStartupWorkFencesAndJoins(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		var work common.StartupWork
		require.True(t, work.Enter())
		release := make(chan struct{})
		releaseWorker := sync.OnceFunc(func() { close(release) })
		finishCallback := sync.OnceFunc(work.Done)
		defer releaseWorker()
		defer finishCallback()
		completed := make(chan struct{})
		require.True(t, work.Go(func() {
			<-release
			close(completed)
		}))

		work.Fence()
		require.False(t, work.Enter())
		require.False(t, work.Go(func() { t.Error("fenced work ran") }))

		joined := make(chan struct{})
		go func() {
			work.Wait()
			close(joined)
		}()
		synctest.Wait()
		require.False(t, channelClosed(joined), "the drain must wait for both admissions")
		releaseWorker()
		synctest.Wait()
		require.True(t, channelClosed(completed))
		require.False(t, channelClosed(joined), "an admitted callback is still active")
		finishCallback()
		synctest.Wait()
		require.True(t, channelClosed(joined))
	})
}

func TestDRWAOriginalGenerationNilStartupWorkAllowsDetachedWork(t *testing.T) {
	var work *common.StartupWork
	require.True(t, work.Enter())
	work.Done()
	completed := make(chan struct{})
	require.True(t, work.Go(func() { close(completed) }))
	<-completed
}

func channelClosed(ch <-chan struct{}) bool {
	select {
	case <-ch:
		return true
	default:
		return false
	}
}
