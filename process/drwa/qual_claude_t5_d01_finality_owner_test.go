package drwa

import (
	"bytes"
	"testing"

	"github.com/stretchr/testify/require"
)

// T5 guard d01NativeCurrentization.go:44, finality term: the source's
// finality owner must be the one bound into the admission. The detached test
// view below shares the bound owner's native accounts and selected-parent
// reader, so every later read succeeds; only the owner identity differs.
// The view is not installed in any native owner.
func TestQualClaudeT5D01DetachedFinalityOwnerIsRefused(t *testing.T) {
	s, w, request := qualFresh19D01Native(t, false)
	s.canonical = w.current
	root, journal := qualSP224State(t, w.store)
	root = bytes.Clone(root)
	unchanged := func(t *testing.T) {
		t.Helper()
		got, entries := qualSP224State(t, w.store)
		require.Equal(t, root, got)
		require.Equal(t, journal, entries)
	}
	accepted := func(t *testing.T) {
		t.Helper()
		require.Zero(t, w.current.calls)
		require.NoError(t, s.VerifyCanonicalD01Currentization(w.ctx, request))
		unchanged(t)
		require.Equal(t, 1, w.current.calls)
		require.Equal(t, request, w.current.request)
		w.current.calls = 0
	}
	accepted(t)

	bound := s.admission.inputs()
	require.Same(t, s.finality, bound.finality)
	detached := &FinalityImport{args: s.finality.args, holderPrior: s.finality.holderPrior}
	require.NotSame(t, s.finality, detached)
	require.Same(t, s.finality.holderPrior, detached.holderPrior)
	require.Equal(t, s.finality.args.Accounts, detached.args.Accounts)
	require.Equal(t, s.reader.gate.codec.state.accounts, detached.args.Accounts)

	view := *s
	view.finality = detached
	require.Same(t, s.admission, view.admission)
	require.Same(t, s.reader, view.reader)
	require.Equal(t, bound, view.admission.inputs())

	// Pinning assertions: both entry points refuse with errD01Enrollment, the
	// canonical recorder is never reached and the native state is unchanged.
	require.ErrorIs(t, view.checkRetainedCurrentization(w.ctx, request), errD01Enrollment)
	require.ErrorIs(t, view.VerifyCanonicalD01Currentization(w.ctx, request), errD01Enrollment)
	require.Zero(t, w.current.calls)
	unchanged(t)

	accepted(t)
}
