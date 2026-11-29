package drwa

import (
	"bytes"
	"testing"

	"github.com/multiversx/mx-chain-core-go/core"
	"github.com/multiversx/mx-chain-core-go/data"
	"github.com/multiversx/mx-chain-core-go/marshal"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// qualSP222RewritingMarshaller is the import's own marshaller. While armed
// it remembers every buffer it is asked to decode - the very slices the
// import decodes from - and on its decode call number `at` it first replaces,
// in place and at the same length, every occurrence of `from` by `to` in
// those buffers. It stands for a collaborator that holds a reference to the
// import's raw headers while the import runs.
type qualSP222RewritingMarshaller struct {
	marshal.Marshalizer
	armed    bool
	calls    int
	at       int
	seen     [][]byte
	from, to []byte
	rewrites int
}

func (m *qualSP222RewritingMarshaller) Unmarshal(obj interface{}, buff []byte) error {
	if m.armed {
		m.calls++
		m.seen = append(m.seen, buff)
		if m.calls == m.at {
			for _, b := range m.seen {
				for i := bytes.Index(b, m.from); i >= 0; i = bytes.Index(b, m.from) {
					copy(b[i:], m.to)
					m.rewrites++
				}
			}
		}
	}
	return m.Marshalizer.Unmarshal(obj, buff)
}

// DEFECTS item 43 (pinned as a measurement in 2fb1042571: on a shard node, 8
// of 14 positions promoted). The finalized-result import builds a witness
// from the raw headers of its own fetch and authenticates it in
// readBoundedContext; it used to take the origin's root from a SECOND decode
// of the same slices (accounts.executionRoot), with no clone and no re-hash.
// It now owns the witness first and takes the root from the very headers the
// read decoded and authenticated (executionRootOf).
//
// The story, on a shard node and on a metachain node: the carrying header H
// claims for S a root that is NOT the one this node sealed. The import must
// refuse the block that would promote S's manifest; the control shows it
// does. Then, at each decode call of that block's import in turn, a
// collaborator that holds the import's raw buffers (its marshaller, the only
// party the slices are ever handed to) rewrites the claimed root into the
// sealed one, in place and at the same length, in every buffer the import
// has decoded from so far.
//
// At every position the import refuses and nothing is final.
func TestQualSP222FinalityImportTakesTheRootFromTheHeaderItAuthenticated(t *testing.T) {
	for _, self := range []uint32{0, core.MetachainShardId} {
		// build runs the story up to the block B whose import would promote
		// S's manifest; honest says whether H claims the sealed root.
		build := func(t *testing.T, honest bool) (*sp222Node, *qualSP222RewritingMarshaller, data.HeaderHandler) {
			n := newSP222Node(t, self, true)
			rewriting := &qualSP222RewritingMarshaller{Marshalizer: n.mar}
			n.mar = rewriting
			n.imp = n.owner()
			s := n.run(n.next(false), "class/a", "class/b")
			sealed := bytes.Clone(n.uncarried[0].root)
			claimed := bytes.Clone(sealed)
			if !honest {
				claimed[0] ^= 0xff
				n.uncarried[0].root = bytes.Clone(claimed)
			}
			h := n.run(n.next(true))
			require.Equal(t, sealed, n.value("seal", n.hash(s)), "S+1 sealed the root of S")
			if self == core.MetachainShardId {
				n.run(n.next(false))
				n.run(n.next(false))
			} else {
				m := n.meta([]data.HeaderHandler{h}, []data.HeaderHandler{s})
				n.run(n.next(false, m))
				n.run(n.next(false, n.meta(nil, nil)))
			}
			require.Empty(t, n.final("class/a"))
			rewriting.from, rewriting.to = claimed, sealed
			if self == core.MetachainShardId {
				return n, rewriting, n.next(false)
			}
			return n, rewriting, n.next(false, n.meta(nil, nil))
		}

		// Control 1: the honest story promotes.
		n, _, b := build(t, true)
		require.NoError(t, n.begin(b), "node %d", self)
		require.NotEmpty(t, n.final("class/a"), "node %d", self)

		// Control 2: H claiming another root is refused; the decode calls of
		// that import are counted.
		n, counting, b := build(t, false)
		counting.armed = true
		require.ErrorIs(t, n.begin(b), ErrFinalityImport, "node %d", self)
		total := counting.calls
		require.Zero(t, counting.rewrites)
		require.Greater(t, total, 2)

		refused, promoted := 0, 0
		var promotedAt []int
		for at := 1; at <= total; at++ {
			n, rewriting, b := build(t, false)
			rewriting.armed, rewriting.at = true, at
			err := n.begin(b)
			rewriting.armed = false
			if err != nil {
				refused++
				continue
			}
			promoted++
			promotedAt = append(promotedAt, at)
		}
		t.Logf("SP2-22_IMPORT_INPLACE node %d: of %d decode calls of the refused import: %d refused, %d PROMOTED on a rewritten root (positions %v)",
			self, total, refused, promoted, promotedAt)
		assert.Equal(t, total, refused+promoted)
		assert.Zero(t, promoted, "node %d: no promotion on a root the authenticated header did not carry (positions %v)", self, promotedAt)
	}
}
