package block_test

import (
	"bytes"
	"testing"

	"github.com/multiversx/mx-chain-core-go/core"
	"github.com/multiversx/mx-chain-core-go/data/block"
	"github.com/multiversx/mx-chain-core-go/marshal"
	"github.com/stretchr/testify/require"

	"github.com/multiversx/mx-chain-go/config"
	"github.com/multiversx/mx-chain-go/process"
	"github.com/multiversx/mx-chain-go/process/asyncExecution/cache"
	"github.com/multiversx/mx-chain-go/process/asyncExecution/executionManager"
	"github.com/multiversx/mx-chain-go/process/mock"
	"github.com/multiversx/mx-chain-go/testscommon/processMocks"
)

// commitWithLaggingExecution commits header n, then brings the node where the execution lags the
// commit: n is committed, n-1 is the last executed block and nothing above n-1 is pending
func commitWithLaggingExecution(t *testing.T, c *v3CommitFailureChain, shardID uint32) {
	commitHeader := newCommitDuplicateProcessorForAnyHeader(t, c, shardID, createExecutionResultsStorerWithoutEpoch(t, 2), &mock.ForkDetectorMock{})
	require.NoError(t, commitHeader(c.headers[2]))

	require.NoError(t, c.execManager.RemovePendingExecutionResultsFromNonce(385))
	c.blockChain.SetLastExecutionInfo(c.headers[1], c.results[1])
	require.Empty(t, pendingNonces(t, c.execManager))
}

func canonicalPairOfHeaderN(c *v3CommitFailureChain) cache.HeaderBodyPair {
	return cache.HeaderBodyPair{Header: c.headers[2], Body: &block.Body{}, HeaderHash: c.hashes[2]}
}

// requireHeaderNStillToBeExecuted checks that the committed header n is the one queued for
// execution and that executing it lets header n+1 verify
func requireHeaderNStillToBeExecuted(t *testing.T, c *v3CommitFailureChain, blocksCache process.BlocksCache, shardID uint32) {
	queued, found := blocksCache.GetByNonce(385)
	require.True(t, found, "header n must stay queued for execution")
	require.Equal(t, c.hashes[2], queued.HeaderHash, "the committed header n must stay queued, not the fork")
	require.Equal(t, uint64(384), c.blockChain.GetLastExecutedBlockHeader().GetNonce(), "n-1 stays the last executed block")

	// the executor runs the queued header n
	added, err := c.tracker.AddExecutionResult(c.results[2])
	require.NoError(t, err)
	require.True(t, added)
	c.blockChain.SetLastExecutionInfo(queued.Header, c.results[2])
	requireCommittedTipKeepsItsExecutionState(t, c, shardID)
}

// The execution lags the commit: the committed header n waits in the queue. A fork of header n,
// verified while the head was n-1, is added for execution after n was committed. Upstream takes the
// queue path for it, as its nonce is above the last executed one, and replaces the committed header
// n in the queue: the fork is executed, its result is refused, n is never executed and header n+1
// can never be verified. The fork is refused and n stays queued.
func TestCommitBlockV3ForkQueuedWhileTheExecutionLagsIsRefused(t *testing.T) {
	t.Parallel()

	for _, shardID := range []uint32{0, core.MetachainShardId} {
		shardID := shardID
		t.Run(commitConcurrentDuplicateName(shardID), func(t *testing.T) {
			t.Parallel()

			c := createV3CommitFailureChain(t, shardID)
			commitWithLaggingExecution(t, c, shardID)
			require.NoError(t, c.execManager.AddPairForExecution(canonicalPairOfHeaderN(c)))

			fork := newForkPair(t, shardID, 385, 3, c.hashes[1], c.headers[2].GetRound()+1, c.results[1])
			err := c.execManager.AddPairForExecution(fork)
			t.Logf("fork of n queued while the execution lags: %v", err)
			requireHeaderNStillToBeExecuted(t, c, c.headersCache, shardID)
			require.Error(t, err, "the fork of the committed header n must be refused")
		})
	}
}

// The queue path still takes every pair that is no proven fork: the committed header n added again
// while the execution lags (backfill), and a header above the head.
func TestCommitBlockV3QueueWhileTheExecutionLagsGoesOnAsBefore(t *testing.T) {
	t.Parallel()

	for _, shardID := range []uint32{0, core.MetachainShardId} {
		shardID := shardID
		t.Run(commitConcurrentDuplicateName(shardID)+"/the committed header n", func(t *testing.T) {
			t.Parallel()

			c := createV3CommitFailureChain(t, shardID)
			commitWithLaggingExecution(t, c, shardID)

			require.NoError(t, c.execManager.AddPairForExecution(canonicalPairOfHeaderN(c)))
			require.NoError(t, c.execManager.AddPairForExecution(canonicalPairOfHeaderN(c)), "the committed header added again")
			requireHeaderNStillToBeExecuted(t, c, c.headersCache, shardID)
		})
		t.Run(commitConcurrentDuplicateName(shardID)+"/a header above the head", func(t *testing.T) {
			t.Parallel()

			c := createV3CommitFailureChain(t, shardID)
			commitWithLaggingExecution(t, c, shardID)
			require.NoError(t, c.execManager.AddPairForExecution(canonicalPairOfHeaderN(c)))

			next := newForkPair(t, shardID, 386, 3, c.hashes[2], c.headers[2].GetRound()+1, c.results[2])
			require.NoError(t, c.execManager.AddPairForExecution(next))
			queued, found := c.headersCache.GetByNonce(386)
			require.True(t, found)
			require.Equal(t, next.HeaderHash, queued.HeaderHash)
			requireHeaderNStillToBeExecuted(t, c, c.headersCache, shardID)
		})
	}
}

// overtakingBlocksCache runs the executor in the window between the last-executed check of
// AddPairForExecution and the queue write, as the executor does when it is not paused
type overtakingBlocksCache struct {
	process.BlocksCache
	overtakeOn []byte
	overtake   func()
	overtaken  bool
}

func (o *overtakingBlocksCache) AddOrReplace(pair cache.HeaderBodyPair) error {
	if !o.overtaken && bytes.Equal(pair.HeaderHash, o.overtakeOn) {
		o.overtaken = true
		o.overtake()
	}

	return o.BlocksCache.AddOrReplace(pair)
}

// The fork of header n takes the queue path while n-1 is the last executed block; the executor
// executes the committed header n before the fork is written to the queue. Upstream then finds n
// executed above the fork and replaces the context: the executed state of the committed header n is
// rewound to n-1 and its result removed, and the fork is queued, so header n+1 can never be
// verified. The fork is refused and the head keeps its execution state.
func TestCommitBlockV3ForkOvertakenByTheExecutionIsRefused(t *testing.T) {
	t.Parallel()

	for _, shardID := range []uint32{0, core.MetachainShardId} {
		shardID := shardID
		t.Run(commitConcurrentDuplicateName(shardID), func(t *testing.T) {
			t.Parallel()

			c := createV3CommitFailureChain(t, shardID)
			commitWithLaggingExecution(t, c, shardID)

			blocksCache := &overtakingBlocksCache{BlocksCache: cache.NewHeaderBodyCache(config.HeaderBodyCacheConfig{})}
			shardCoordinator := mock.NewMultiShardsCoordinatorMock(3)
			shardCoordinator.CurrentShard = shardID
			execManager, err := executionManager.NewExecutionManager(executionManager.ArgsExecutionManager{
				BlocksCache:             blocksCache,
				ExecutionResultsTracker: c.tracker,
				BlockChain:              c.blockChain,
				Headers:                 c.headersPool,
				PostProcessTransactions: initDataPool().PostProcessTransactions(),
				ExecutedMiniBlocks:      initDataPool().ExecutedMiniBlocks(),
				StorageService:          initStore(),
				Marshaller:              &marshal.GogoProtoMarshalizer{},
				ShardCoordinator:        shardCoordinator,
			})
			require.NoError(t, err)
			require.NoError(t, execManager.SetHeadersExecutor(&processMocks.HeadersExecutorMock{}))
			require.NoError(t, execManager.AddPairForExecution(canonicalPairOfHeaderN(c)))

			fork := newForkPair(t, shardID, 385, 3, c.hashes[1], c.headers[2].GetRound()+1, c.results[1])
			blocksCache.overtakeOn = fork.HeaderHash
			blocksCache.overtake = func() {
				// the executor takes the committed header n from the queue and executes it
				blocksCache.BlocksCache.Remove(385)
				added, errAdd := c.tracker.AddExecutionResult(c.results[2])
				require.NoError(t, errAdd)
				require.True(t, added)
				c.blockChain.SetLastExecutionInfo(c.headers[2], c.results[2])
			}

			err = execManager.AddPairForExecution(fork)
			queued, found := blocksCache.GetByNonce(385)
			t.Logf("fork overtaken by the execution: %v, overtaken=%v, fork queued=%v, last executed=%d, pending=%v", err, blocksCache.overtaken,
				found && bytes.Equal(queued.HeaderHash, fork.HeaderHash), c.blockChain.GetLastExecutedBlockHeader().GetNonce(), pendingNonces(t, c.execManager))
			require.False(t, found && bytes.Equal(queued.HeaderHash, fork.HeaderHash), "the fork must not be queued for execution")
			if blocksCache.overtaken {
				requireCommittedTipKeepsItsExecutionState(t, c, shardID)
			} else {
				requireHeaderNStillToBeExecuted(t, c, blocksCache, shardID)
			}
			require.Error(t, err, "the fork of the committed header n must be refused")
		})
	}
}
