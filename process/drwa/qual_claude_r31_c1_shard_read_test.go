package drwa

import (
	"bytes"
	"testing"

	"github.com/stretchr/testify/require"
)

// C1-050b / C1-051 / C1-054 (nativeInitialShardHistory.go:43-46): the
// retained reader's error, an empty record and the content hash are each
// independently decisive, even when the returned bytes are a valid header.
func TestQualClaudeR31C1RetainedMetaReadIntegrity(t *testing.T) {
	x := newQualR31C1Shard(t, nil)
	require.NoError(t, x.verify(x.previous))
	tipRaw := bytes.Clone(x.source.raw[string(x.tip)])

	t.Run("reader-error-with-valid-bytes", func(t *testing.T) {
		defer x.source.reset()
		for _, hash := range [][]byte{x.tip, x.origin, x.legacy, x.gh} {
			x.source.reset()
			target := bytes.Clone(hash)
			x.source.replace = func(h []byte, _ int) ([]byte, bool, error) {
				if !bytes.Equal(h, target) {
					return nil, false, nil
				}
				return bytes.Clone(x.source.raw[string(h)]), true, errQualR31C1Unavailable
			}
			require.ErrorIs(t, x.verify(x.previous), ErrFinalityImport)
		}
	})

	t.Run("empty-record-under-empty-content-hash", func(t *testing.T) {
		empty := x.args.Hasher.Compute("")
		x.source.raw[string(empty)] = []byte{}
		defer delete(x.source.raw, string(empty))
		r := &nativeInitialShardMetaReader{owner: x.f, source: x.source, remaining: x.f.args.RecipientEvidenceBytes}
		raw, err := r.read(empty)
		require.ErrorIs(t, err, ErrFinalityImport)
		require.Nil(t, raw)
		require.Equal(t, x.f.args.RecipientEvidenceBytes, r.remaining)
		require.ErrorIs(t, x.verify(empty), ErrFinalityImport)
	})

	t.Run("valid-header-bytes-under-another-hash", func(t *testing.T) {
		// Direct: the retained tip bytes stored under a hash they do not have.
		wrong := x.args.Hasher.Compute("qual-claude-r31-c1 unrelated retained key")
		x.source.raw[string(wrong)] = tipRaw
		defer delete(x.source.raw, string(wrong))
		r := &nativeInitialShardMetaReader{owner: x.f, source: x.source, remaining: x.f.args.RecipientEvidenceBytes}
		raw, err := r.read(wrong)
		require.ErrorIs(t, err, ErrFinalityImport)
		require.Nil(t, raw)
		anchor := &metaRegistryAnchor{candidateHash: x.binding.Executing, metaHash: wrong, executedHash: x.origin,
			root: x.originRoot, nonce: 2, round: 3, epoch: 0}
		r = &nativeInitialShardMetaReader{owner: x.f, source: x.source, remaining: x.f.args.RecipientEvidenceBytes}
		require.ErrorIs(t, r.verify(nativeInitialShardHistoryData{binding: x.binding, anchor: anchor},
			func([]byte, bool) error { return nil }), ErrFinalityImport)
		// Control: the same anchor under the true tip hash is complete.
		anchor.metaHash = x.tip
		r = &nativeInitialShardMetaReader{owner: x.f, source: x.source, remaining: x.f.args.RecipientEvidenceBytes}
		require.NoError(t, r.verify(nativeInitialShardHistoryData{binding: x.binding, anchor: anchor},
			func([]byte, bool) error { return nil }))

		// End to end: the retention reader answers the second request for
		// the selected tip with another valid native tip (different seed).
		other := x.cloneTip(t)
		other.RandSeed = []byte("qual-claude-r31-c1 other seed")
		otherRaw, err := x.args.Marshaller.Marshal(other)
		require.NoError(t, err)
		defer x.source.reset()
		x.source.reset()
		x.source.replace = func(h []byte, count int) ([]byte, bool, error) {
			if bytes.Equal(h, x.tip) && count == 2 {
				return bytes.Clone(otherRaw), true, nil
			}
			return nil, false, nil
		}
		require.ErrorIs(t, x.verify(x.tip), ErrFinalityImport)
		require.Equal(t, 2, x.source.counts[string(x.tip)])
	})
	x.source.reset()
	require.NoError(t, x.verify(x.previous))
}
