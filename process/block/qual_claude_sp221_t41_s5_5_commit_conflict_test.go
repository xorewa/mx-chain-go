package block_test

import (
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/multiversx/mx-chain-go/process"
)

// SP2-21 T41-S5-5 conflicting persistence while candidate 1 is in flight.
// Harness and labels: qual_claude_sp221_t41_s5_5_busy_test.go. These cases
// assert the existing fail-closed busy refusal at the native commit entries;
// they record the observed result and change no production code.

// Boundaries shardblockProposal.go:455-480 and metablockProposal.go:506-525:
// the proposal-state commit of a second candidate through the installed
// processor while candidate 1 is in flight.
func TestQualClaudeSP221T41S55ConflictingProposalCommitThroughInstalledOwner(t *testing.T) {
	for _, chain := range qualClaudeT41Chains {
		t.Run(chain, func(t *testing.T) {
			n := qualClaudeT41NewNode(t, chain)
			n.runInFlight(t, func(before qualClaudeT41Journals) {
				err := n.processor.CommitBlockProposalState(n.header(2), []byte("candidate 2"))
				assert.ErrorIs(t, err, process.ErrBlockProcessorBusy, "the conflicting commit is refused busy")
				assert.Equal(t, before, n.journals(), "candidate 1's uncommitted writes are not committed")
				assert.Zero(t, n.owner.commits)
				assert.Empty(t, n.imp.ends)
				assert.Zero(t, n.imp.prepares)
			})
			n.requireNoPartialCommit(t)
			n.acceptedCommit(t, n.owner, n.imp)
		})
	}
}

// Boundary baseProcess.go:2804-2825 (commitState): a DRWA persistence attempt
// through a processor other than the installed one, sharing the node's
// account stores and native process status handler, while candidate 1 is in
// flight on the installed processor.
func TestQualClaudeSP221T41S55ConflictingStateCommitThroughOtherOwner(t *testing.T) {
	for _, chain := range qualClaudeT41Chains {
		t.Run(chain, func(t *testing.T) {
			n := qualClaudeT41NewNode(t, chain)
			otherOwner, otherImport := &qualClaudeT41Owner{}, &qualClaudeT41Import{}
			other := qualClaudeT41Processor(t, chain, n.user, n.peer, n.status, otherOwner, otherImport, n.stop)
			n.runInFlight(t, func(before qualClaudeT41Journals) {
				err := other.CommitBlockProposalState(n.header(2), []byte("candidate 2"))
				assert.ErrorIs(t, err, process.ErrBlockProcessorBusy, "the other owner's commit is refused busy")
				assert.Equal(t, before, n.journals(), "candidate 1's uncommitted writes are not committed")
				assert.Zero(t, otherOwner.commits)
				assert.Empty(t, otherImport.ends)
				assert.Zero(t, n.owner.commits)
				assert.Empty(t, n.imp.ends)
			})
			n.requireNoPartialCommit(t)
			n.acceptedCommit(t, n.owner, n.imp)
			require.Zero(t, otherOwner.begins)
			require.Zero(t, otherOwner.commits)
		})
	}
}
