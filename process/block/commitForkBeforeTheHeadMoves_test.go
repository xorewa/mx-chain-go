package block_test

import (
	"bytes"
	"testing"

	"github.com/multiversx/mx-chain-core-go/core"
	"github.com/multiversx/mx-chain-core-go/data"
	"github.com/stretchr/testify/require"

	"github.com/multiversx/mx-chain-go/process/asyncExecution/cache"
	"github.com/multiversx/mx-chain-go/process/mock"
)

// setExecutionUpToTheHead brings the fixture to head n-1, last executed n-1 and only the result of
// n-1 pending, before header n is added or committed
func setExecutionUpToTheHead(t *testing.T, c *v3CommitFailureChain) {
	require.NoError(t, c.execManager.RemovePendingExecutionResultsFromNonce(385))
	c.blockChain.SetLastExecutionInfo(c.headers[1], c.results[1])
	require.Equal(t, []uint64{384}, pendingNonces(t, c.execManager))
}

// requireForkLeftOutOfTheExecution checks the execution state once the committed header n is in
// the queue again: n-1 is the last executed block, nothing above it is pending, the fork is not
// queued; executing n lets header n+1 verify
func requireForkLeftOutOfTheExecution(t *testing.T, c *v3CommitFailureChain, fork cache.HeaderBodyPair, shardID uint32) {
	queued, found := c.headersCache.GetByNonce(385)
	t.Logf("queued at 385: found=%v isFork=%v; head=%d lastExecuted=%d pending=%v", found,
		found && bytes.Equal(queued.HeaderHash, fork.HeaderHash), c.blockChain.GetCurrentBlockHeader().GetNonce(),
		c.blockChain.GetLastExecutedBlockHeader().GetNonce(), pendingNonces(t, c.execManager))
	require.Equal(t, c.hashes[1], c.blockChain.GetLastExecutionResult().GetHeaderHash(), "the committed n-1 must be the last executed block")
	requireHeaderNStillToBeExecuted(t, c, c.headersCache, shardID)
}

// Sync adds the committed header n for execution and then commits it; consensus verifies its fork
// n' against the head n-1 and adds it between the two. The head guard of AddPairForExecution sees
// the head n-1 and lets n' take the place of n in the queue. The commit of n then queues n again:
// otherwise the executor runs n', its result is refused against the head n, n is never executed
// and header n+1 can never be verified.
func TestCommitBlockV3ForkQueuedBeforeTheHeadMovesIsReplacedByTheCommit(t *testing.T) {
	t.Parallel()

	for _, shardID := range []uint32{0, core.MetachainShardId} {
		shardID := shardID
		t.Run(commitConcurrentDuplicateName(shardID), func(t *testing.T) {
			t.Parallel()

			c := createV3CommitFailureChain(t, shardID)
			setExecutionUpToTheHead(t, c)
			commitHeader := newCommitDuplicateProcessorForAnyHeader(t, c, shardID, createExecutionResultsStorerWithoutEpoch(t, 2), &mock.ForkDetectorMock{})

			require.NoError(t, c.execManager.AddPairForExecution(canonicalPairOfHeaderN(c)), "sync adds n")
			fork := newForkPair(t, shardID, 385, 3, c.hashes[1], c.headers[2].GetRound()+1, c.results[1])
			t.Logf("consensus adds n' while the head is n-1: %v", c.execManager.AddPairForExecution(fork))

			require.NoError(t, commitHeader(c.headers[2]), "sync commits n")
			require.Error(t, commitHeader(fork.Header), "the late commit of n' fails its validity check")
			requireForkLeftOutOfTheExecution(t, c, fork, shardID)
		})
	}
}

// As above, but the executor runs n' before the head moves: its result is accepted, as no block is
// committed at n yet. The commit of n drops that pending result; without more, n' stays the last
// executed block, n is never executed and header n+1 can never be verified. The commit of n replaces
// the executed n' as AddPairForExecution replaces a block: the execution state goes back to n-1 and
// n is queued.
func TestCommitBlockV3ForkExecutedBeforeTheHeadMovesIsReplacedByTheCommit(t *testing.T) {
	t.Parallel()

	for _, shardID := range []uint32{0, core.MetachainShardId} {
		shardID := shardID
		t.Run(commitConcurrentDuplicateName(shardID), func(t *testing.T) {
			t.Parallel()

			c := createV3CommitFailureChain(t, shardID)
			setExecutionUpToTheHead(t, c)
			commitHeader := newCommitDuplicateProcessorForAnyHeader(t, c, shardID, createExecutionResultsStorerWithoutEpoch(t, 2), &mock.ForkDetectorMock{})

			require.NoError(t, c.execManager.AddPairForExecution(canonicalPairOfHeaderN(c)), "sync adds n")
			fork := newForkPair(t, shardID, 385, 3, c.hashes[1], c.headers[2].GetRound()+1, c.results[1])
			require.NoError(t, c.execManager.AddPairForExecution(fork), "consensus adds n' while the head is n-1")

			// the executor runs the queued n' while the head is still n-1
			forkResult := newExecutionResultFor(shardID, fork.Header, fork.HeaderHash)
			added, err := c.tracker.AddExecutionResult(forkResult)
			require.NoError(t, err)
			require.True(t, added)
			c.blockChain.SetLastExecutionInfo(fork.Header, forkResult)

			require.NoError(t, commitHeader(c.headers[2]), "sync commits n")
			requireForkLeftOutOfTheExecution(t, c, fork, shardID)
		})
	}
}

// The commit leaves the execution alone when no fork is proven: the committed n queued, the
// committed n already executed, and nothing queued at n.
func TestCommitBlockV3CommitWithoutAForkLeavesTheExecutionAsBefore(t *testing.T) {
	t.Parallel()

	for _, shardID := range []uint32{0, core.MetachainShardId} {
		shardID := shardID
		t.Run(commitConcurrentDuplicateName(shardID)+"/n queued", func(t *testing.T) {
			t.Parallel()

			c := createV3CommitFailureChain(t, shardID)
			setExecutionUpToTheHead(t, c)
			commitHeader := newCommitDuplicateProcessorForAnyHeader(t, c, shardID, createExecutionResultsStorerWithoutEpoch(t, 2), &mock.ForkDetectorMock{})
			require.NoError(t, c.execManager.AddPairForExecution(canonicalPairOfHeaderN(c)))

			require.NoError(t, commitHeader(c.headers[2]))
			requireHeaderNStillToBeExecuted(t, c, c.headersCache, shardID)
		})
		t.Run(commitConcurrentDuplicateName(shardID)+"/n executed", func(t *testing.T) {
			t.Parallel()

			c := createV3CommitFailureChain(t, shardID)
			commitHeader := newCommitDuplicateProcessorForAnyHeader(t, c, shardID, createExecutionResultsStorerWithoutEpoch(t, 2), &mock.ForkDetectorMock{})

			require.NoError(t, commitHeader(c.headers[2]))
			_, found := c.headersCache.GetByNonce(385)
			require.False(t, found, "nothing is queued again for an executed block")
			requireCommittedTipKeepsItsExecutionState(t, c, shardID)
		})
		t.Run(commitConcurrentDuplicateName(shardID)+"/nothing queued at n", func(t *testing.T) {
			t.Parallel()

			c := createV3CommitFailureChain(t, shardID)
			setExecutionUpToTheHead(t, c)
			commitHeader := newCommitDuplicateProcessorForAnyHeader(t, c, shardID, createExecutionResultsStorerWithoutEpoch(t, 2), &mock.ForkDetectorMock{})

			require.NoError(t, commitHeader(c.headers[2]))
			_, found := c.headersCache.GetByNonce(385)
			require.False(t, found, "the commit adds nothing to the queue")
			require.Equal(t, uint64(384), c.blockChain.GetLastExecutedBlockHeader().GetNonce())
		})
	}
}

// The executed fork may lie below the last executed block, when a block on top of n' was executed
// too. The commit of n finds n' by walking down from the last executed block and replaces it. When
// the last executed block cannot be found, no fork is proven and the execution is left as before.
func TestCommitBlockV3ExecutedForkBelowTheLastExecutedBlockIsReplacedByTheCommit(t *testing.T) {
	t.Parallel()

	for _, shardID := range []uint32{0, core.MetachainShardId} {
		shardID := shardID
		for _, inPool := range []bool{true, false} {
			inPool := inPool
			name := "/the executed blocks are found"
			if !inPool {
				name = "/the last executed block is not found"
			}
			t.Run(commitConcurrentDuplicateName(shardID)+name, func(t *testing.T) {
				t.Parallel()

				c := createV3CommitFailureChain(t, shardID)
				setExecutionUpToTheHead(t, c)
				commitHeader := newCommitDuplicateProcessorForAnyHeader(t, c, shardID, createExecutionResultsStorerWithoutEpoch(t, 2), &mock.ForkDetectorMock{})

				require.NoError(t, c.execManager.AddPairForExecution(canonicalPairOfHeaderN(c)))
				fork := newForkPair(t, shardID, 385, 3, c.hashes[1], c.headers[2].GetRound()+1, c.results[1])
				require.NoError(t, c.execManager.AddPairForExecution(fork))
				forkResult := newExecutionResultFor(shardID, fork.Header, fork.HeaderHash)
				forkChild := newForkPair(t, shardID, 386, 3, fork.HeaderHash, c.headers[2].GetRound()+2, forkResult)
				forkChildResult := newExecutionResultFor(shardID, forkChild.Header, forkChild.HeaderHash)
				c.headersPool.AddHeader(fork.HeaderHash, fork.Header)
				if inPool {
					c.headersPool.AddHeader(forkChild.HeaderHash, forkChild.Header)
				}

				// the executor runs n' and the block on top of it while the head is still n-1
				for _, result := range []data.BaseExecutionResultHandler{forkResult, forkChildResult} {
					added, err := c.tracker.AddExecutionResult(result)
					require.NoError(t, err)
					require.True(t, added)
				}
				c.blockChain.SetLastExecutionInfo(forkChild.Header, forkChildResult)

				require.NoError(t, commitHeader(c.headers[2]))
				if !inPool {
					require.Equal(t, forkChild.HeaderHash, c.blockChain.GetLastExecutionResult().GetHeaderHash(), "without a proof the execution is left as before")
					return
				}
				requireForkLeftOutOfTheExecution(t, c, fork, shardID)
			})
		}
	}
}
