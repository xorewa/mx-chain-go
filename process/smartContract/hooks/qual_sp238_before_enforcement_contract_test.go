package hooks_test

import (
	"testing"

	"github.com/multiversx/mx-chain-core-go/data"
	"github.com/multiversx/mx-chain-core-go/data/block"
	"github.com/stretchr/testify/require"

	ht "github.com/multiversx/mx-chain-go/process/drwa/headertime"
	"github.com/multiversx/mx-chain-go/process/smartContract/hooks"
)

// The lifecycle contract of the before-enforcement answer (DEFECTS item 28):
// the distinct answer exists only while the evaluation of a block the
// activation predicate rejects is live on an open hook. From that state, each
// path that ends, replaces, invalidates or closes an evaluation or the hook
// is walked, and the context reader's answer afterwards is asserted.
//
// The marker and the hook's typed invalidation are two mechanisms: the
// invalidation (a raw installation) does not clear the marker, because the
// rejected block's own installer IS the raw setter. Two rows below are
// therefore the known exception, measured by Lane T at the processor: with
// that evaluation live, a raw installation by another owner leaves the
// distinct answer in place - a lease-bound call in that window is a denial
// instead of a fault; nothing is written either way.
func TestQualSP238BeforeEnforcementAnswerLifecycleContract(t *testing.T) {
	enforced := func(epoch uint32, round uint64) bool { return epoch >= 10 && round >= 22 }
	early := func() data.HeaderHandler { return &block.HeaderV3{Epoch: 10, Round: 21, TimestampMs: 100} }
	late := func() data.HeaderHandler { return &block.HeaderV3{Epoch: 10, Round: 22, TimestampMs: 200} }
	const (
		distinct = "the distinct answer"
		plain    = "the plain inactive answer"
		issued   = "a context"
	)
	answer := func(hook *hooks.BlockChainHookImpl) string {
		context, err := hook.EvaluatedHeaderTimeContext()
		switch {
		case err == nil:
			require.NotNil(t, context)
			return issued
		case context != nil:
			t.Fatalf("a context with an error: %v", err)
		}
		require.ErrorIs(t, err, ht.ErrInactiveHeaderTime, "every answer without a context is an inactive answer here")
		if isBefore(err) {
			return distinct
		}
		return plain
	}
	for _, path := range []struct {
		label string
		walk  func(hook *hooks.BlockChainHookImpl, install func(data.HeaderHandler) error, end func())
		want  string
	}{
		{"nothing further: the evaluation is live", func(*hooks.BlockChainHookImpl, func(data.HeaderHandler) error, func()) {}, distinct},
		{"the block's own installation through its installer", func(_ *hooks.BlockChainHookImpl, install func(data.HeaderHandler) error, _ func()) {
			require.NoError(t, install(early()))
		}, distinct},
		{"its end", func(_ *hooks.BlockChainHookImpl, _ func(data.HeaderHandler) error, end func()) { end() }, plain},
		{"its end twice", func(_ *hooks.BlockChainHookImpl, _ func(data.HeaderHandler) error, end func()) { end(); end() }, plain},
		{"its installation and its end", func(_ *hooks.BlockChainHookImpl, install func(data.HeaderHandler) error, end func()) {
			require.NoError(t, install(early()))
			end()
		}, plain},
		{"the next begin, for another rejected block", func(hook *hooks.BlockChainHookImpl, _ func(data.HeaderHandler) error, _ func()) {
			_, next, err := hook.BeginDRWAHeaderEvaluationForHeader(&block.HeaderV3{Epoch: 9, Round: 30, TimestampMs: 100})
			require.NoError(t, err)
			t.Cleanup(next)
		}, distinct},
		{"the next begin for another rejected block, then the first one's late end", func(hook *hooks.BlockChainHookImpl, _ func(data.HeaderHandler) error, end func()) {
			_, next, err := hook.BeginDRWAHeaderEvaluationForHeader(&block.HeaderV3{Epoch: 9, Round: 30, TimestampMs: 100})
			require.NoError(t, err)
			t.Cleanup(next)
			end()
		}, distinct},
		{"the next begin, for an enforced block, installed", func(hook *hooks.BlockChainHookImpl, _ func(data.HeaderHandler) error, _ func()) {
			install, next, err := hook.BeginDRWAHeaderEvaluationForHeader(late())
			require.NoError(t, err)
			t.Cleanup(next)
			require.NoError(t, install(late()))
		}, issued},
		{"the next begin for an enforced block, not yet installed", func(hook *hooks.BlockChainHookImpl, _ func(data.HeaderHandler) error, _ func()) {
			_, next, err := hook.BeginDRWAHeaderEvaluationForHeader(late())
			require.NoError(t, err)
			t.Cleanup(next)
		}, plain},
		{"the next begin for an enforced block, installed and ended", func(hook *hooks.BlockChainHookImpl, _ func(data.HeaderHandler) error, _ func()) {
			install, next, err := hook.BeginDRWAHeaderEvaluationForHeader(late())
			require.NoError(t, err)
			require.NoError(t, install(late()))
			next()
		}, plain},
		{"the next begin, with no header", func(hook *hooks.BlockChainHookImpl, _ func(data.HeaderHandler) error, _ func()) {
			_, next, err := hook.BeginDRWAHeaderEvaluationForHeader(nil)
			require.NoError(t, err)
			t.Cleanup(next)
		}, plain},
		{"the next begin, of the kind without a candidate header", func(hook *hooks.BlockChainHookImpl, _ func(data.HeaderHandler) error, _ func()) {
			_, next, err := hook.BeginDRWAHeaderEvaluation()
			require.NoError(t, err)
			t.Cleanup(next)
		}, plain},
		{"the hook's Close", func(hook *hooks.BlockChainHookImpl, _ func(data.HeaderHandler) error, _ func()) {
			require.NoError(t, hook.Close())
		}, plain},
		{"the hook's Close, then the evaluation's end", func(hook *hooks.BlockChainHookImpl, _ func(data.HeaderHandler) error, end func()) {
			require.NoError(t, hook.Close())
			end()
		}, plain},
		// The known exception: the typed invalidation is not the marker.
		{"KNOWN EXCEPTION: a raw installation of another header by another owner, the evaluation still live",
			func(hook *hooks.BlockChainHookImpl, _ func(data.HeaderHandler) error, _ func()) {
				require.NoError(t, hook.SetCurrentHeader(late()))
			}, distinct},
		{"KNOWN EXCEPTION: a refused raw installation (no header), the evaluation still live",
			func(hook *hooks.BlockChainHookImpl, _ func(data.HeaderHandler) error, _ func()) {
				require.Error(t, hook.SetCurrentHeader(nil))
			}, distinct},
		{"that raw installation, then the evaluation's end", func(hook *hooks.BlockChainHookImpl, _ func(data.HeaderHandler) error, end func()) {
			require.NoError(t, hook.SetCurrentHeader(late()))
			end()
		}, plain},
	} {
		hook, _ := qualS1CandidateHook(t, enforced)
		require.Equal(t, plain, answer(hook), "%s: before any evaluation", path.label)
		install, end, err := hook.BeginDRWAHeaderEvaluationForHeader(early())
		require.NoError(t, err, path.label)
		t.Cleanup(end)
		require.Equal(t, distinct, answer(hook), "%s: the rejected block's evaluation is live", path.label)
		path.walk(hook, install, end)
		require.Equal(t, path.want, answer(hook), path.label)
	}
}

func isBefore(err error) bool {
	for e := err; e != nil; {
		if e == ht.ErrHeaderTimeBeforeEnforcement {
			return true
		}
		unwrapper, ok := e.(interface{ Unwrap() error })
		if !ok {
			return false
		}
		e = unwrapper.Unwrap()
	}
	return false
}
