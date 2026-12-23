package block_test

import (
	"errors"
	"testing"

	"github.com/multiversx/mx-chain-core-go/core"
	"github.com/multiversx/mx-chain-core-go/data"
	"github.com/multiversx/mx-chain-core-go/data/block"
	"github.com/multiversx/mx-chain-core-go/hashing/sha256"
	"github.com/multiversx/mx-chain-core-go/marshal"
	"github.com/stretchr/testify/require"

	"github.com/multiversx/mx-chain-go/process/asyncExecution/cache"
	"github.com/multiversx/mx-chain-go/process/asyncExecution/executionManager"
	"github.com/multiversx/mx-chain-go/process/mock"
)

func newForkPair(t *testing.T, shardID uint32, nonce uint64, epoch uint32, prevHash []byte, round uint64, result data.BaseExecutionResultHandler) cache.HeaderBodyPair {
	fork := newV3Header(shardID, nonce, epoch, prevHash)
	switch h := fork.(type) {
	case *block.HeaderV3:
		h.Round = round
	case *block.MetaBlockV3:
		h.Round = round
	}
	setV3ExecutionResults(t, shardID, fork, []data.BaseExecutionResultHandler{result}, result)
	hash, err := core.CalculateHash(&marshal.GogoProtoMarshalizer{}, sha256.NewSha256(), fork)
	require.NoError(t, err)

	return cache.HeaderBodyPair{Header: fork, Body: &block.Body{}, HeaderHash: hash}
}

// Sync, or consensus, verifies a fork of header n while the head is n-1; the other caller commits n
// meanwhile; the fork is then added for execution and committed. Adding it as a replacement would
// rewind the executed state below the committed head and queue a block that is never committed:
// header n+1 could never be verified. The fork is refused and the head keeps its execution state.
func TestCommitBlockV3ForkAddedForExecutionAfterTheHeadMovedIsRefused(t *testing.T) {
	t.Parallel()

	for _, shardID := range []uint32{0, core.MetachainShardId} {
		shardID := shardID
		cases := map[string]func(c *v3CommitFailureChain) cache.HeaderBodyPair{
			"a fork of header n": func(c *v3CommitFailureChain) cache.HeaderBodyPair {
				return newForkPair(t, shardID, 385, 3, c.hashes[1], c.headers[2].GetRound()+1, c.results[1])
			},
			"a fork of header n-1": func(c *v3CommitFailureChain) cache.HeaderBodyPair {
				return newForkPair(t, shardID, 384, 2, c.hashes[0], c.headers[1].GetRound()+1, c.results[0])
			},
		}
		for name, forkPair := range cases {
			forkPair := forkPair
			t.Run(commitConcurrentDuplicateName(shardID)+"/"+name, func(t *testing.T) {
				t.Parallel()

				c := createV3CommitFailureChain(t, shardID)
				commitHeader := newCommitDuplicateProcessorForAnyHeader(t, c, shardID, createExecutionResultsStorerWithoutEpoch(t, 2), &mock.ForkDetectorMock{})
				require.NoError(t, commitHeader(c.headers[2]))
				pair := forkPair(c)

				err := c.execManager.AddPairForExecution(pair)
				require.True(t, errors.Is(err, executionManager.ErrPairForksTheCommittedChain), "unexpected error: %v", err)
				cached, found := c.headersCache.GetByNonce(pair.Header.GetNonce())
				require.False(t, found && string(cached.HeaderHash) == string(pair.HeaderHash), "the fork must not be queued for execution")
				requireCommittedTipKeepsItsExecutionState(t, c, shardID)

				err = commitHeader(pair.Header)
				require.Error(t, err)
				t.Logf("fork commit: %v", err)
				requireCommittedTipKeepsItsExecutionState(t, c, shardID)
			})
		}
	}
}

// The refusal needs a positive proof of the fork. A committed header added again, or a header whose
// committed counterpart cannot be found, is replaced as before.
func TestCommitBlockV3ReplacementBelowTheHeadWithoutAProvenForkGoesOnAsBefore(t *testing.T) {
	t.Parallel()

	for _, shardID := range []uint32{0, core.MetachainShardId} {
		shardID := shardID
		t.Run(commitConcurrentDuplicateName(shardID)+"/the committed header n-1", func(t *testing.T) {
			t.Parallel()

			c := createV3CommitFailureChain(t, shardID)
			commitHeader := newCommitDuplicateProcessorForAnyHeader(t, c, shardID, createExecutionResultsStorerWithoutEpoch(t, 2), &mock.ForkDetectorMock{})
			require.NoError(t, commitHeader(c.headers[2]))

			// the upstream replacement then looks for the result before n-1, which the tracker no longer holds
			err := c.execManager.AddPairForExecution(cache.HeaderBodyPair{Header: c.headers[1], Body: &block.Body{}, HeaderHash: c.hashes[1]})
			require.False(t, errors.Is(err, executionManager.ErrPairForksTheCommittedChain), "the committed header is no fork: %v", err)
			t.Logf("replacement of the committed n-1: %v", err)
		})
		t.Run(commitConcurrentDuplicateName(shardID)+"/a committed header that is not found", func(t *testing.T) {
			t.Parallel()

			c := createV3CommitFailureChain(t, shardID)
			commitHeader := newCommitDuplicateProcessorForAnyHeader(t, c, shardID, createExecutionResultsStorerWithoutEpoch(t, 2), &mock.ForkDetectorMock{})
			require.NoError(t, commitHeader(c.headers[2]))

			// the walk from the head reaches the anchor of the chain, which is in no pool or storer
			pair := newForkPair(t, shardID, 382, 2, []byte("prev-of-382"), c.headers[0].GetRound(), c.results[0])
			err := c.execManager.AddPairForExecution(pair)
			require.False(t, errors.Is(err, executionManager.ErrPairForksTheCommittedChain), "no fork is proven: %v", err)
			t.Logf("replacement without a proven fork: %v", err)
		})
	}
}
