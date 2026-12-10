package processing

import (
	"math/big"
	"strings"
	"testing"

	"github.com/multiversx/mx-chain-core-go/data/block"
	"github.com/stretchr/testify/require"

	"github.com/multiversx/mx-chain-go/process/drwa"
	"github.com/multiversx/mx-chain-go/vm"
)

// SP2-25 (R57 claim): after a block that registers a token is rolled back,
// the native classification candidate must stop reporting the token as
// regulated at once (Architecture v4.2.8 L4868-4869: rollback discards the
// overlay delta), before the next BeginExecution. The earlier SP2-23 O-3
// revert test cannot observe this: its block (activation) adds no member, so
// the token is regulated before, during and after that block.
func qualClaudeSP225RegisteredInBlock(t *testing.T) (*qualF6Chain, string) {
	t.Helper()
	c := qualF6NewChain(t)
	c.sendIntent()
	// Processed, NOT committed (qualF6Chain.execute would commit it).
	r := c.r
	tx, hash, receipt := c.original(r.key, r.issuer, r.nonce, big.NewInt(1000), c.move+qualF6LiveESDTGas+qualF6LiveESDTGas+c.carriers, r.registrationCall())
	r.nonce++
	header, headerHash := c.next()
	_, err := c.blocks.ProcessBlockProposal(header, headerHash, &block.Body{MiniBlocks: []*block.MiniBlock{c.pool(r.issuer, tx, hash, receipt)}})
	require.NoError(t, err)
	require.NoError(t, c.executionError())
	token := ""
	for _, line := range c.w.outcome() {
		require.False(t, strings.HasPrefix(line, "signalError|"), "%q", line)
		if strings.HasPrefix(line, "upgradeProperties|") {
			token = strings.Split(line, "|")[1]
		}
	}
	require.Regexp(t, "^TOKEN-[0-9a-f]{6}$", token)
	regulated, err := c.w.node.owner.ClassifyToken([]byte(token))
	require.NoError(t, err)
	require.True(t, regulated, "this block's own registration is visible in the candidate")
	committed, err := c.w.node.owner.ReadOnlyClassifier(c.w.node.user, c.w.node.peer).ClassifyToken([]byte(token))
	require.NoError(t, err)
	require.False(t, committed, "the committed snapshot does not hold it")
	return c, token
}

func requireClassifyDiscarded(t *testing.T, c *qualF6Chain, token string, why string) {
	t.Helper()
	regulated, err := c.w.node.owner.ClassifyToken([]byte(token))
	require.NoError(t, err, why)
	require.False(t, regulated, "%s: the reverted block's registration must not remain regulated in the candidate", why)
}

func TestQualClaudeSP225RevertBlockProposalStateDiscardsClassificationOverlay(t *testing.T) {
	c, token := qualClaudeSP225RegisteredInBlock(t)
	require.NoError(t, c.blocks.RevertBlockProposalState())
	requireClassifyDiscarded(t, c, token, "after RevertBlockProposalState")
}

func TestQualClaudeSP225RevertCurrentBlockDiscardsClassificationOverlay(t *testing.T) {
	c, token := qualClaudeSP225RegisteredInBlock(t)
	c.blocks.RevertCurrentBlock()
	requireClassifyDiscarded(t, c, token, "after RevertCurrentBlock")
}

// R57 finding: a discard that cannot complete must fail closed (Architecture
// v4.2.8 L4868-4875). The cleanup failure is injected by running the owner's
// rollback hook while the user store still holds the block's journal, which
// is what a failed RevertToSnapshot leaves behind.
func TestQualClaudeSP225FailedOverlayDiscardFailsClosed(t *testing.T) {
	c, token := qualClaudeSP225RegisteredInBlock(t)
	owner, user := c.w.node.owner, c.w.node.user
	require.NotZero(t, user.JournalLen(), "the processed block is not committed")

	err := owner.RolledBack()
	require.ErrorIs(t, err, vm.ErrDRWAExecution)
	require.ErrorIs(t, err, drwa.ErrUncommittedState)

	// (a)+(b): the candidate is retired; it never answers as if the delta held.
	regulated, err := owner.ClassifyToken([]byte(token))
	require.False(t, regulated)
	require.ErrorIs(t, err, drwa.ErrExecutionInterrupted)
	require.ErrorIs(t, err, drwa.ErrUncommittedState)

	// (d): the ordinary revert completes without a panic and empties the journal.
	require.NotPanics(t, func() { c.blocks.RevertCurrentBlock() })
	require.Zero(t, user.JournalLen())

	// (c): the next block's verification refuses, with the same identity.
	err = owner.BeginExecution()
	require.ErrorIs(t, err, vm.ErrDRWAExecution)
	require.ErrorIs(t, err, drwa.ErrExecutionInterrupted)
	regulated, err = owner.ClassifyToken([]byte(token))
	require.False(t, regulated)
	require.ErrorIs(t, err, drwa.ErrExecutionInterrupted)
}
