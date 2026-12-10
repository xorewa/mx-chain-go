package drwa

import (
	"bytes"
	"testing"

	"github.com/stretchr/testify/require"
)

// Reuse the existing labelled synthetic OPEN world. Only the detached
// position reader is called; no original, transfer or position write is
// performed. The retained parent and local records are the native fixture's
// own results, not independently supplied state.
func TestQualPre10CovNativePositionRead(t *testing.T) {
	c := newClaudeHolderWorld(t, 0, true)
	require.NoError(t, c.a.BindNativeCurrentControl(c.w.setup))
	ctx := c.open(c.n.next(false))
	defer c.clock.End(ctx)
	setup := c.w.setup
	ceb := c.w.ceb.body
	require.Equal(t, sp238SLifecycle(string(ceb.token), ceb.epoch, "OPEN"), c.w.n.value(sp238SLifecycleKey(string(ceb.token))))
	view := lifecycleReadView{token: bytes.Clone(ceb.token), cebEpoch: ceb.epoch,
		cebHash: bytes.Clone(c.w.ceb.hash), activation: "Active", lifecycle: "OPEN",
		tokenType: ceb.tokenType, supplyOrigin: bytes.Clone(ceb.supplyOrigin),
		supplyOriginShard: ceb.supplyOriginShard, closurePlan: bytes.Clone(ceb.closurePlan)}
	supply := c.w.n.value(sp238SOuterKey(supplyStatePrefix, string(ceb.token)))
	positions := c.w.n.value(sp238SOuterKey(positionTrackingPrefix, string(ceb.token)))
	require.NotEmpty(t, supply)
	require.NotEmpty(t, positions)
	reader, err := NewNativeDirectPositionContext(setup, c.a)
	require.NoError(t, err)
	root, journal := qualSP224State(t, c.n.store)
	check := func() {
		t.Helper()
		after, afterJournal := qualSP224State(t, c.n.store)
		require.Equal(t, root, after)
		require.Equal(t, journal, afterJournal)
		require.Equal(t, supply, c.w.n.value(sp238SOuterKey(supplyStatePrefix, string(ceb.token))))
		require.Equal(t, positions, c.w.n.value(sp238SOuterKey(positionTrackingPrefix, string(ceb.token))))
	}
	require.NoError(t, reader.VerifyLocalSetupState(ctx, view, supply, positions))
	check()

	t.Run("missing local position observation", func(t *testing.T) {
		require.ErrorIs(t, reader.VerifyLocalSetupState(ctx, view, supply, nil), errSetupLocalState)
		check()
	})
	t.Run("missing origin supply observation", func(t *testing.T) {
		require.ErrorIs(t, reader.VerifyLocalSetupState(ctx, view, nil, positions), errSetupLocalState)
		check()
	})
	t.Run("closure plan unavailable", func(t *testing.T) {
		incomplete := view
		incomplete.closurePlan = nil
		require.ErrorIs(t, reader.VerifyLocalSetupState(ctx, incomplete, supply, positions), errSupplyAccounting)
		check()
	})
	t.Run("plane reader unavailable", func(t *testing.T) {
		c.plane.err = ErrFinalityImport
		defer func() { c.plane.err = nil }()
		require.ErrorIs(t, reader.VerifyLocalSetupState(ctx, view, supply, positions), errSetupLocalState)
		check()
	})
	require.NoError(t, reader.VerifyLocalSetupState(ctx, view, supply, positions))
	check()
}
