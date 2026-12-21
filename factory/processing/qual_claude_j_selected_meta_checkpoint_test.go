package processing

import (
	"errors"
	"testing"

	"github.com/multiversx/mx-chain-go/process/drwa"
	"github.com/multiversx/mx-chain-go/vm"
	"github.com/stretchr/testify/require"
)

// Lane J, item 6 (R-2): the selected-meta replay extends forward from this
// node's completed checkpoint at shard nonce N instead of from genesis.
// SYNTHETIC TEST-ONLY shard chain without metachain references (entry 253):
// the forward cursor mechanics, membership check and persistence are real.

func (c *jChain) selectedMetaSource() *drwaFinalityEvidence {
	source := c.newSource()
	source.selectedMeta = &selectedMetaContextHistory{retention: source.retention, maxBytes: 4096}
	return source
}

type jReplayRun struct {
	meta  []byte
	err   error
	calls int
}

func (c *jChain) replay(source *drwaFinalityEvidence, binding drwa.NativeInitialPlaneBinding) jReplayRun {
	var r jReplayRun
	for r.calls < 10000 {
		r.calls++
		r.meta, _, r.err = source.selectedMetaPredecessor(binding)
		if !errors.Is(r.err, vm.ErrDRWANativeWorkPending) {
			break
		}
	}
	return r
}

func TestQualClaudeJSelectedMetaReplayExtendsForward(t *testing.T) {
	c := newJChain(t, 21)
	c.extend(400, 0, 0)
	source := c.selectedMetaSource()
	first := c.replay(source, c.target(1))
	require.NoError(t, first.err)
	require.Equal(t, c.metaHash, first.meta)
	require.Greater(t, first.calls, 10, "the first replay pays the history once")
	require.NotNil(t, source.selectedMetaCheckpoints.latest, "completion keeps the forward checkpoint")
	t.Logf("H=%d first replay: %d calls (one shard block per call)", len(c.headers)-1, first.calls)
	for block := 0; block < 10; block++ {
		c.extend(1, 0, 0)
		run := c.replay(source, c.target(1))
		require.NoError(t, run.err)
		require.Equal(t, 1, run.calls, "caught up: one call per block, never pending")
		require.Equal(t, c.metaHash, run.meta)
	}
	require.NotNil(t, source.selectedMetaCheckpoints.final, "a checkpoint at or below the final nonce is kept")

	// Restart (option (a)): the persisted checkpoint is trusted.
	c.extend(20, 0, 0)
	restarted := c.selectedMetaSource()
	run := c.replay(restarted, c.target(1))
	require.NoError(t, run.err)
	require.LessOrEqual(t, run.calls, 21, "O(missed blocks) after a restart, one block per call")

	// A replacement of the latest blocks extends from the final checkpoint.
	final := restarted.selectedMetaCheckpoints.final
	require.NotNil(t, final)
	c.truncate(final.ShardNonce)
	c.extend(3, 0, 4)
	run = c.replay(restarted, c.target(1))
	require.NoError(t, run.err)
	require.Equal(t, 3, run.calls, "three replaced blocks from the final checkpoint, not from genesis")

	// A fork below both checkpoints that grows past them: the checkpoints'
	// shard blocks are not on the new selected chain (nonce-index
	// membership), so the replay starts from genesis and completes.
	low := min(restarted.selectedMetaCheckpoints.final.ShardNonce, restarted.selectedMetaCheckpoints.latest.ShardNonce)
	c.truncate(low - 5)
	c.extend(20, 0, 6)
	run = c.replay(restarted, c.target(1))
	require.NoError(t, run.err, "fallback to genesis, never a stale checkpoint")
	require.Greater(t, run.calls, 20)

	// A fork below every checkpoint replays from genesis.
	c.truncate(10)
	c.extend(60, 0, 5)
	run = c.replay(restarted, c.target(1))
	require.NoError(t, run.err)
	require.Greater(t, run.calls, 1)

	// A corrupt checkpoint record is a local record fault.
	raw, err := c.retention.Get([]byte(selectedMetaCheckpointLatestKey))
	require.NoError(t, err)
	raw[len(raw)/2] ^= 1
	require.NoError(t, c.retention.Put([]byte(selectedMetaCheckpointLatestKey), raw))
	c.extend(1, 0, 5)
	got := c.replay(c.selectedMetaSource(), c.target(1))
	require.ErrorIs(t, got.err, vm.ErrDRWAExecution)
	require.NotErrorIs(t, got.err, vm.ErrDRWANativeWorkPending)
}

// jDropSelectedMetaCheckpoints removes this node's forward checkpoints so a
// fixture exercises the replay from the accepted genesis.
func jDropSelectedMetaCheckpoints(source *drwaFinalityEvidence) {
	source.selectedMetaReplayMu.Lock()
	defer source.selectedMetaReplayMu.Unlock()
	source.selectedMetaCheckpoints = selectedMetaCheckpointState{}
	if source.retention != nil && source.retention.store != nil {
		_ = source.retention.store.Remove([]byte(selectedMetaCheckpointLatestKey))
		_ = source.retention.store.Remove([]byte(selectedMetaCheckpointFinalKey))
	}
}
