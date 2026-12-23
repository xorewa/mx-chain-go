package block_test

import (
	"errors"
	"testing"

	"github.com/multiversx/mx-chain-core-go/core"
	"github.com/stretchr/testify/require"

	"github.com/multiversx/mx-chain-go/process"
	"github.com/multiversx/mx-chain-go/process/asyncExecution/cache"
	"github.com/multiversx/mx-chain-go/process/mock"
)

// failingEnsureExecutionManager fails the check of the committed pair once
type failingEnsureExecutionManager struct {
	process.ExecutionManager
	failures int
}

func (f *failingEnsureExecutionManager) EnsureCommittedPairForExecution(pair cache.HeaderBodyPair) error {
	if f.failures > 0 {
		f.failures--
		return errors.New("ensure committed pair failure")
	}

	return f.ExecutionManager.EnsureCommittedPairForExecution(pair)
}

// When the committed pair cannot be put back for execution, the commit fails and is undone as any
// failure after the validity check: the head stays n-1 and the commit of n can be retried
// as sync retries it.
func TestCommitBlockV3FailedCheckOfTheCommittedPairRevertsTheCommitForARetry(t *testing.T) {
	t.Parallel()

	for _, shardID := range []uint32{0, core.MetachainShardId} {
		shardID := shardID
		t.Run(commitConcurrentDuplicateName(shardID), func(t *testing.T) {
			t.Parallel()

			c := createV3CommitFailureChain(t, shardID)
			setExecutionUpToTheHead(t, c)
			c.execManager = &failingEnsureExecutionManager{ExecutionManager: c.execManager, failures: 1}
			commitHeader := newCommitDuplicateProcessorForAnyHeader(t, c, shardID, createExecutionResultsStorerWithoutEpoch(t, 2), &mock.ForkDetectorMock{})
			require.NoError(t, c.execManager.AddPairForExecution(canonicalPairOfHeaderN(c)))

			err := commitHeader(c.headers[2])
			require.ErrorContains(t, err, "ensure committed pair failure")
			require.Equal(t, c.hashes[1], c.blockChain.GetCurrentBlockHeaderHash(), "the failed commit is undone")

			// the retry adds n for execution again and commits it, as sync does
			require.NoError(t, c.execManager.AddPairForExecution(canonicalPairOfHeaderN(c)))
			require.NoError(t, commitHeader(c.headers[2]), "the retry of n")
			requireHeaderNStillToBeExecuted(t, c, c.headersCache, shardID)
		})
	}
}
