package drwa

import (
	"errors"
	"testing"

	"github.com/multiversx/mx-chain-go/process"
	"github.com/stretchr/testify/require"
)

// qualR31C1ExtendedRefs retains count further native metachain headers over
// the tip and names them all, in chain order, as the executing block's
// metachain references with the tip as cross-notarized predecessor.
func qualR31C1ExtendedRefs(t *testing.T, count int) func(x *qualR31C1Shard) ([][]byte, []byte) {
	return func(x *qualR31C1Shard) ([][]byte, []byte) {
		return x.extendMeta(t, count), x.tip
	}
}

// C1-074 (nativeInitialShardHistory.go:102): an executing block naming
// exactly the native bound of metachain references is verified; the same
// fixture naming one more reference is refused before any retained record is
// requested or charged.
func TestQualClaudeR31C1ReferenceCountBoundBeforeReads(t *testing.T) {
	bound := process.MaxMetaHeadersAllowedInOneShardBlock
	accepted := newQualR31C1ShardWith(t, qualR31C1ExtendedRefs(t, bound))
	accepted.source.reset()
	err := accepted.verify(accepted.previous)
	for i := 0; errors.Is(err, ErrInitialHistoryIncomplete) && i < bound; i++ {
		err = accepted.verify(accepted.previous)
	}
	require.NoError(t, err, "the full authenticated history must complete through bounded continuations")
	require.Greater(t, len(accepted.source.requests), bound)

	refused := newQualR31C1ShardWith(t, qualR31C1ExtendedRefs(t, bound+1))
	refused.source.reset()
	require.ErrorIs(t, refused.verify(refused.previous), ErrFinalityImport)
	require.Empty(t, refused.source.requests)
}

// C1-077 / C1-078 (nativeInitialShardHistory.go:111-120): an unavailable
// predecessor or reference stops the verifier at that record; no further
// retained record is requested or charged. Each case first verifies the
// same fixture, and again after the record is restored.
func TestQualClaudeR31C1UnavailableRecordStopsReads(t *testing.T) {
	t.Run("predecessor", func(t *testing.T) {
		x := newQualR31C1Shard(t, func(th, oh, _ []byte) ([][]byte, []byte) { return [][]byte{th}, oh })
		require.NoError(t, x.verify(x.previous))
		raw := x.source.raw[string(x.origin)]
		delete(x.source.raw, string(x.origin))
		x.source.reset()
		require.ErrorIs(t, x.verify(x.previous), ErrFinalityImport)
		require.Equal(t, [][]byte{x.origin}, x.source.requests)
		x.source.raw[string(x.origin)] = raw
		x.source.reset()
		require.NoError(t, x.verify(x.previous))
	})
	t.Run("first-of-two-references", func(t *testing.T) {
		var refs [][]byte
		x := newQualR31C1ShardWith(t, func(x *qualR31C1Shard) ([][]byte, []byte) {
			refs = x.extendMeta(t, 2)
			return refs, x.tip
		})
		x.source.reset()
		require.NoError(t, x.verify(x.previous))
		require.Equal(t, [][]byte{x.tip, refs[0], refs[1]}, x.source.requests[:3])

		raw := x.source.raw[string(refs[0])]
		delete(x.source.raw, string(refs[0]))
		x.source.reset()
		require.ErrorIs(t, x.verify(x.previous), ErrFinalityImport)
		require.Equal(t, [][]byte{x.tip, refs[0]}, x.source.requests)

		x.source.raw[string(refs[0])] = raw
		x.source.reset()
		require.NoError(t, x.verify(x.previous))
	})
}
