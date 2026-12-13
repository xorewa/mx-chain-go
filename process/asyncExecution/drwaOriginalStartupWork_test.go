package asyncExecution

import (
	"sync"
	"testing"
	"time"

	"github.com/multiversx/mx-chain-go/common"
	"github.com/multiversx/mx-chain-go/testscommon"
	"github.com/stretchr/testify/require"
)

func TestDRWAOriginalGenerationExecutorDrainsInFlightWork(t *testing.T) {
	var work common.StartupWork
	entered, release := make(chan struct{}), make(chan struct{})
	var releaseOnce sync.Once
	unblock := func() { releaseOnce.Do(func() { close(release) }) }
	defer unblock()
	args := createMockArgs()
	args.StartupWork = &work
	args.BlockChain = &testscommon.ChainHandlerStub{
		GetLastExecutedBlockInfoCalled: func() (uint64, []byte, []byte) {
			close(entered)
			<-release
			return 0, nil, nil
		},
	}
	executor, err := NewHeadersExecutor(args)
	require.NoError(t, err)
	executor.StartExecution()
	defer func() { require.NoError(t, executor.Close()) }()
	select {
	case <-entered:
	case <-time.After(3 * time.Second):
		t.Fatal("executor did not reach the native chain read")
	}

	work.Fence()
	require.NoError(t, executor.Close())
	drained := make(chan struct{})
	go func() {
		work.Wait()
		close(drained)
	}()
	select {
	case <-drained:
		t.Fatal("startup drain returned while the execution loop was still in flight")
	case <-time.After(25 * time.Millisecond):
	}
	unblock()
	select {
	case <-drained:
	case <-time.After(3 * time.Second):
		t.Fatal("startup drain did not return after the execution loop exited")
	}
}
