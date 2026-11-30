package asyncExecution

import (
	"errors"
	"sync/atomic"
	"testing"
	"time"

	"github.com/multiversx/mx-chain-core-go/data"
	"github.com/multiversx/mx-chain-core-go/data/block"
	"github.com/stretchr/testify/require"

	"github.com/multiversx/mx-chain-go/process/asyncExecution/cache"
	"github.com/multiversx/mx-chain-go/testscommon"
	"github.com/multiversx/mx-chain-go/testscommon/processMocks"
)

// Lane T coverage (Contract §6), round 2: headersExecutor.start (L213–217) and
// handleProcessError (L288–290) on 11a2f259ab, the P-05 rollback-status path
// of DEFECTS item 26.
//
// Expected behaviour, fixed first from the code (retainRollbackFailure
// L427–438, the paused predicate L166) and Lane H's defect-26 rule: an error
// that reports a failed rollback of the proposal (BlockRollbackFailed) is
// retained and the executor executes nothing more — no retry of that block and
// no next block — whether it comes on the first attempt (start) or on a retry
// (handleProcessError). An ordinary error is retried.

type lanetCovRollbackFailed struct{ error }

func (lanetCovRollbackFailed) BlockRollbackFailed() {}

func lanetCovExecutorArgs(process func(call uint32) error, calls *uint32) ArgsHeadersExecutor {
	prevHash := []byte("prevHash")
	args := createMockArgs()
	args.BlockChain = &testscommon.ChainHandlerStub{
		GetLastExecutedBlockHeaderCalled: func() data.HeaderHandler { return &block.HeaderV3{Nonce: 0} },
		GetLastExecutionResultCalled: func() data.BaseExecutionResultHandler {
			return &block.BaseExecutionResult{HeaderNonce: 0, HeaderHash: prevHash}
		},
		GetLastExecutedBlockInfoCalled: func() (uint64, []byte, []byte) { return 0, prevHash, nil },
	}
	args.BlocksCache = &processMocks.BlocksCacheMock{
		GetByNonceCalled: func(nonce uint64) (cache.HeaderBodyPair, bool) {
			if nonce != 1 {
				return cache.HeaderBodyPair{}, false
			}
			return cache.HeaderBodyPair{Header: &block.Header{Nonce: 1, PrevHash: prevHash}, HeaderHash: []byte("h1"), Body: &block.Body{}}, true
		},
	}
	args.BlockProcessor = &processMocks.BlockProcessorStub{
		ProcessBlockProposalCalled: func(data.HeaderHandler, []byte, data.BodyHandler) (data.BaseExecutionResultHandler, error) {
			return nil, process(atomic.AddUint32(calls, 1))
		},
	}
	return args
}

func (he *headersExecutor) lanetCovRollbackFailed() bool {
	he.mutPaused.Lock()
	defer he.mutPaused.Unlock()
	return he.rollbackFailed
}

func TestQualLanetCovExecutorHaltsOnAFailedProposalRollback(t *testing.T) {
	rollback := lanetCovRollbackFailed{errors.New("lanet-cov: proposal rollback failed")}

	t.Run("on the first attempt", func(t *testing.T) {
		var calls uint32
		executor, err := NewHeadersExecutor(lanetCovExecutorArgs(func(uint32) error { return rollback }, &calls))
		require.NoError(t, err)
		executor.StartExecution()
		defer func() { _ = executor.Close() }()
		require.Eventually(t, executor.lanetCovRollbackFailed, 5*time.Second, 10*time.Millisecond)
		// Longer than one retry back-off (timeToSleepOnError): nothing more runs.
		time.Sleep(3 * timeToSleepOnError)
		require.Equal(t, uint32(1), atomic.LoadUint32(&calls), "no retry and no next block after a failed rollback")
	})

	t.Run("on a retry after an ordinary error", func(t *testing.T) {
		var calls uint32
		ordinary := errors.New("lanet-cov: ordinary processing error")
		executor, err := NewHeadersExecutor(lanetCovExecutorArgs(func(call uint32) error {
			if call == 1 {
				return ordinary
			}
			return rollback
		}, &calls))
		require.NoError(t, err)
		executor.StartExecution()
		defer func() { _ = executor.Close() }()
		require.Eventually(t, executor.lanetCovRollbackFailed, 5*time.Second, 10*time.Millisecond)
		time.Sleep(3 * timeToSleepOnError)
		require.Equal(t, uint32(2), atomic.LoadUint32(&calls), "the ordinary error was retried once; the failed rollback ended execution")
	})
}
