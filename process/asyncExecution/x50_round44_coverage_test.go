package asyncExecution

import (
	"sync/atomic"
	"testing"

	"github.com/multiversx/mx-chain-core-go/data"
	"github.com/multiversx/mx-chain-core-go/data/block"
	"github.com/multiversx/mx-chain-go/common"
	"github.com/multiversx/mx-chain-go/process/asyncExecution/cache"
	"github.com/multiversx/mx-chain-go/testscommon/processMocks"
	"github.com/stretchr/testify/require"
)

func TestX50HeadersExecutorRefusesWorkAfterStartupFence(t *testing.T) {
	work := &common.StartupWork{}
	work.Fence()
	args := createMockArgs()
	args.StartupWork = work
	var processed atomic.Uint32
	args.BlockProcessor = &processMocks.BlockProcessorStub{ProcessBlockProposalCalled: func(data.HeaderHandler, []byte, data.BodyHandler) (data.BaseExecutionResultHandler, error) {
		processed.Add(1)
		return &block.BaseExecutionResult{}, nil
	}}
	executor, err := NewHeadersExecutor(args)
	require.NoError(t, err)

	require.NoError(t, executor.blocksCache.AddOrReplace(cache.HeaderBodyPair{Header: &block.Header{Nonce: 1}, Body: &block.Body{}, HeaderHash: []byte("fenced")}))
	executor.StartExecution()
	require.NotNil(t, executor.cancelFunc)
	require.NoError(t, executor.Close())
	require.Zero(t, processed.Load(), "fenced startup must not process a header queued before start")
}
