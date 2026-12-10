package hooks

import (
	"testing"

	ht "github.com/multiversx/mx-chain-go/process/drwa/headertime"
	"github.com/stretchr/testify/require"
)

func TestQualR57SP224EndClearsActiveOperation(t *testing.T) {
	bh, op, context := headerOperation(t)
	raw := bh.currentHdr
	hash := qualTimeHeaderHash(t, raw)
	ms := bh.CurrentTimeStampMs()
	require.EqualValues(t, 1234567, ms)
	require.Same(t, op, bh.drwaTime.active.Load())
	require.True(t, op.valid.Load())
	require.False(t, op.ended.Load())
	got, err := bh.EvaluatedHeaderTimeContext()
	require.NoError(t, err)
	require.Same(t, context, got)

	op.end()
	require.Nil(t, bh.drwaTime.active.Load(), "ended operation must leave no active owner")
	require.False(t, op.valid.Load())
	require.True(t, op.ended.Load())
	got, err = bh.EvaluatedHeaderTimeContext()
	require.ErrorIs(t, err, ht.ErrInactiveHeaderTime)
	require.Nil(t, got)
	require.Zero(t, bh.drwaTime.leases.Load())
	require.Same(t, raw, bh.currentHdr)
	require.Equal(t, hash, qualTimeHeaderHash(t, bh.currentHdr))
	require.Equal(t, ms, bh.CurrentTimeStampMs())

	// A new native operation can acquire the released gate. Ending the old
	// operation again must not affect the new operation.
	_, end, err := bh.BeginDRWAHeaderEvaluation()
	require.NoError(t, err)
	t.Cleanup(end)
	next := bh.drwaTime.active.Load()
	require.NotNil(t, next)
	require.NotSame(t, op, next)
	op.end()
	require.Same(t, next, bh.drwaTime.active.Load())
	end()
	require.Nil(t, bh.drwaTime.active.Load())
	require.Equal(t, hash, qualTimeHeaderHash(t, bh.currentHdr))
}
