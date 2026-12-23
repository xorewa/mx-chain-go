package block_test

import (
	"testing"

	"github.com/multiversx/mx-chain-core-go/core"
	"github.com/stretchr/testify/require"

	"github.com/multiversx/mx-chain-go/process/mock"
)

// C7 audit: the repeated-commit skip covers only the header at the chain head. A late commit of the
// header before it (n-1, for instance a consensus commit of n-1 that enters after sync committed
// n-1 and n) also fails its validity check without changing anything. Its revert removes from
// nonce n-1, which the execution manager clamps to lastNotarized+1 = n: the result of n and n
// itself leave the tracker and the blocks cache, the stuck signature of R1c.
func TestC7Audit_LateCommitOfTheHeaderBeforeTheTipKeepsTheTipState(t *testing.T) {
	for _, shardID := range []uint32{0, core.MetachainShardId} {
		shardID := shardID
		t.Run(commitConcurrentDuplicateName(shardID), func(t *testing.T) {
			c := createV3CommitFailureChain(t, shardID)
			commitHeader := newCommitDuplicateProcessorForAnyHeader(t, c, shardID, createExecutionResultsStorerWithoutEpoch(t, 2), &mock.ForkDetectorMock{})
			require.NoError(t, commitHeader(c.headers[2]))
			requireCommittedTipKeepsItsExecutionState(t, c, shardID)

			err := commitHeader(c.headers[1])
			require.Error(t, err, "header n-1 is below the committed head")
			t.Logf("late commit of n-1: %v", err)
			requireCommittedTipKeepsItsExecutionState(t, c, shardID)
		})
	}
}
