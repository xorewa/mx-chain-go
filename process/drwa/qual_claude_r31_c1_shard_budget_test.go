package drwa

import (
	"bytes"
	"testing"

	"github.com/stretchr/testify/require"
)

// C1-052 / C1-053 / C1-055 / C1-076 (nativeInitialShardHistory.go:44,48,
// 106-109): the aggregate evidence allowance is charged for the executing
// block, every requested hash and every record. The exact total is enough;
// one byte less refuses.
func TestQualClaudeR31C1EvidenceBudgetExactBoundary(t *testing.T) {
	for _, refs := range []bool{false, true} {
		t.Run(map[bool]string{false: "retained-anchor", true: "explicit-reference"}[refs], func(t *testing.T) {
			var choose func(th, oh, lh []byte) ([][]byte, []byte)
			if refs {
				choose = func(th, oh, _ []byte) ([][]byte, []byte) { return [][]byte{th}, oh }
			}
			x := newQualR31C1Shard(t, choose)
			x.source.reset()
			require.NoError(t, x.verify(x.previous))
			_, executing, _, err := x.f.ExecutingBlock()
			require.NoError(t, err)
			total := len(executing)
			for _, hash := range x.source.requests {
				total += len(hash) + len(x.source.raw[string(hash)])
			}
			require.Greater(t, len(x.source.requests), 3)
			saved := x.f.args.RecipientEvidenceBytes
			defer func() { x.f.args.RecipientEvidenceBytes = saved }()
			x.f.args.RecipientEvidenceBytes = total
			require.NoError(t, x.verify(x.previous))
			// Lane J2, old -> new (R-6, approved bound change): total-1 refused
			// (one aggregate charge for the executing block, every hash and
			// record). Reads are now metered per record and per step under the
			// per-type bound, so the AggregateBytes frame no longer limits them;
			// the exact per-record charge is still pinned on the reader below.
			x.f.args.RecipientEvidenceBytes = total - 1
			require.NoError(t, x.verify(x.previous))

			// The same charges observed on the reader itself.
			hash := bytes.Clone(x.tip)
			raw := x.source.raw[string(hash)]
			r := &nativeInitialShardMetaReader{owner: x.f, source: x.source, remaining: len(hash) + len(raw)}
			got, err := r.read(hash)
			require.NoError(t, err)
			require.Equal(t, raw, got)
			require.Zero(t, r.remaining)
			r = &nativeInitialShardMetaReader{owner: x.f, source: x.source, remaining: len(hash) + len(raw) + 7}
			_, err = r.read(hash)
			require.NoError(t, err)
			require.Equal(t, 7, r.remaining)
			r = &nativeInitialShardMetaReader{owner: x.f, source: x.source, remaining: len(hash) + len(raw) - 1}
			got, err = r.read(hash)
			require.ErrorIs(t, err, ErrFinalityImport)
			require.Nil(t, got)
			require.Equal(t, len(hash)+len(raw)-1, r.remaining)
		})
	}
}
