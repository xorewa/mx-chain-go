package hooks_test

import (
	"testing"

	"github.com/multiversx/mx-chain-core-go/data/block"
	"github.com/stretchr/testify/require"

	ht "github.com/multiversx/mx-chain-go/process/drwa/headertime"
)

// DEFECTS item 28: the typed view says why it issues no context when a block
// of a known coordinate is in evaluation and the activation predicate is
// false for it - from the begin of that evaluation to its end or to the next
// begin, whichever is first - and gives the plain inactive answer in every
// other state. The distinct answer is an inactive answer (errors.Is), it
// issues no context, and native installation is unchanged.
func TestQualSP238TheSourceSaysABlockIsBeforeEnforcement(t *testing.T) {
	enforced := func(epoch uint32, round uint64) bool { return epoch >= 10 && round >= 22 }
	before := func(t *testing.T, err error) {
		t.Helper()
		require.ErrorIs(t, err, ht.ErrHeaderTimeBeforeEnforcement)
		require.ErrorIs(t, err, ht.ErrInactiveHeaderTime)
	}
	plain := func(t *testing.T, err error) {
		t.Helper()
		require.ErrorIs(t, err, ht.ErrInactiveHeaderTime)
		require.NotErrorIs(t, err, ht.ErrHeaderTimeBeforeEnforcement)
	}
	early := &block.HeaderV3{Epoch: 10, Round: 21, TimestampMs: 100}
	late := &block.HeaderV3{Epoch: 10, Round: 22, TimestampMs: 200}

	hook, _ := qualS1CandidateHook(t, enforced)
	// No evaluation at all.
	_, err := hook.EvaluatedHeaderTimeContext()
	plain(t, err)

	// A block before the enforcement round: from begin, through the native
	// installation, to end.
	install, end, err := hook.BeginDRWAHeaderEvaluationForHeader(early)
	require.NoError(t, err)
	context, err := hook.EvaluatedHeaderTimeContext()
	require.Nil(t, context)
	before(t, err)
	require.NoError(t, install(early))
	require.EqualValues(t, 21, hook.CurrentRound(), "native installation as before")
	context, err = hook.EvaluatedHeaderTimeContext()
	require.Nil(t, context)
	before(t, err)
	end()
	end()
	_, err = hook.EvaluatedHeaderTimeContext()
	plain(t, err)

	// Before the enforcement epoch likewise.
	_, end, err = hook.BeginDRWAHeaderEvaluationForHeader(&block.HeaderV3{Epoch: 9, Round: 30, TimestampMs: 100})
	require.NoError(t, err)
	_, err = hook.EvaluatedHeaderTimeContext()
	before(t, err)

	// The next begin clears it, whatever the earlier owner does afterwards:
	// an enforced block issues its context, and the earlier end changes nothing.
	installLate, endLate, err := hook.BeginDRWAHeaderEvaluationForHeader(late)
	require.NoError(t, err)
	require.NoError(t, installLate(late))
	context, err = hook.EvaluatedHeaderTimeContext()
	require.NoError(t, err)
	require.NotNil(t, context)
	end()
	context, err = hook.EvaluatedHeaderTimeContext()
	require.NoError(t, err)
	require.NotNil(t, context)
	endLate()
	// An ended evaluation of an enforced block is not a block before enforcement.
	_, err = hook.EvaluatedHeaderTimeContext()
	plain(t, err)

	// A begin before enforcement after it, then a begin without a header:
	// the coordinate is unknown, so the answer is the plain one.
	_, endEarly, err := hook.BeginDRWAHeaderEvaluationForHeader(early)
	require.NoError(t, err)
	_, err = hook.EvaluatedHeaderTimeContext()
	before(t, err)
	_, endNil, err := hook.BeginDRWAHeaderEvaluationForHeader(nil)
	require.NoError(t, err)
	_, err = hook.EvaluatedHeaderTimeContext()
	plain(t, err)
	endNil()
	// The earlier owner's late end does not bring the answer back.
	endEarly()
	_, err = hook.EvaluatedHeaderTimeContext()
	plain(t, err)

	// An earlier owner's end does not clear a later block's answer.
	_, endFirst, err := hook.BeginDRWAHeaderEvaluationForHeader(early)
	require.NoError(t, err)
	_, endSecond, err := hook.BeginDRWAHeaderEvaluationForHeader(early)
	require.NoError(t, err)
	endFirst()
	_, err = hook.EvaluatedHeaderTimeContext()
	before(t, err)
	endSecond()
	_, err = hook.EvaluatedHeaderTimeContext()
	plain(t, err)

	// The begin without a candidate header (the epoch-only predicate) never
	// gives the distinct answer.
	other, _ := qualS1CandidateHook(t, nil)
	_, endOther, err := other.BeginDRWAHeaderEvaluation()
	require.NoError(t, err)
	_, err = other.EvaluatedHeaderTimeContext()
	require.Error(t, err)
	require.NotErrorIs(t, err, ht.ErrHeaderTimeBeforeEnforcement)
	endOther()
}
