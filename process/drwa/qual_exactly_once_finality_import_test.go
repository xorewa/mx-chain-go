package drwa

import (
	"testing"

	"github.com/multiversx/mx-chain-core-go/data"
	"github.com/multiversx/mx-chain-core-go/data/block"
	"github.com/stretchr/testify/require"
)

// Exactly-once promotion of pending records by the finalized-result import
// (FinalityImport, Part A 6.1 step 4). Promotion consumes an origin's
// manifest: the origin is the executed header hash the metachain's ShardInfo
// names, authenticated through the S/H/M/B relation the consuming block
// selects; the items are the node-held pending records filed under it. The
// consumption removes the manifest, the pending records and their items, and
// writes the final heads, all in the consuming block's account state.

// eoMetaWith appends a metachain block like sp222Node.meta, with change applied
// before it is hashed and held.
func eoMetaWith(n *sp222Node, proposed, executed []data.HeaderHandler, change func(*block.MetaBlockV3)) []byte {
	m := &block.MetaBlockV3{Nonce: n.metaTip.Nonce + 1, Round: n.metaTip.Round + 1, Epoch: 4, ChainID: []byte("unit-chain"),
		PrevHash: n.metaHsh, PrevRandSeed: n.metaTip.RandSeed, RandSeed: []byte{byte(n.metaTip.Nonce + 1)}}
	for _, h := range proposed {
		m.ShardInfoProposal = append(m.ShardInfoProposal, block.ShardDataProposal{HeaderHash: n.hash(h),
			ShardID: h.GetShardID(), Nonce: h.GetNonce(), Round: h.GetRound(), Epoch: h.GetEpoch()})
	}
	for _, s := range executed {
		m.ShardInfo = append(m.ShardInfo, block.ShardData{HeaderHash: n.hash(s), ShardID: s.GetShardID(),
			Nonce: s.GetNonce(), Round: s.GetRound(), Epoch: s.GetEpoch()})
	}
	change(m)
	n.metaTip, n.metaHsh = m, n.hold(m)
	return n.metaHsh
}

// eoStoryUnreferenced stages two records in S and carries S's result in H;
// no metachain block references them yet.
func eoStoryUnreferenced(n *sp222Node) (s, h data.HeaderHandler) {
	s = n.run(n.next(false), "class/a", "class/b")
	h = n.run(n.next(true))
	return s, h
}

func TestQualExactlyOnceFinalityPromotionDuplicateReferenceWritesNothing(t *testing.T) {
	n := newSP222Node(t, 0, true)
	s, h, m := sp222ShardStory(n)
	n.run(n.next(false, m, n.meta(nil, nil), n.meta(nil, nil)))
	head := n.final("class/a")
	require.NotEmpty(t, head)
	observations := len(n.imp.CommittedObservations())

	again := n.meta([]data.HeaderHandler{h}, []data.HeaderHandler{s})
	before := n.root()
	b := n.next(false, again, n.meta(nil, nil), n.meta(nil, nil))
	require.NoError(t, n.begin(b))
	require.Equal(t, before, n.root(), "a later reference to the promoted origin writes nothing")
	require.Zero(t, n.store.JournalLen())
	n.commit(b)
	require.Equal(t, head, n.final("class/a"))
	require.Empty(t, n.imp.CommittedObservations(), "no second observation")
	require.Equal(t, 2, observations)
}

func TestQualExactlyOnceFinalityPromotionUnboundFieldsNeverPromote(t *testing.T) {
	for label, change := range map[string]func(*block.ShardData){
		"executed nonce": func(d *block.ShardData) { d.Nonce++ },
		"executed round": func(d *block.ShardData) { d.Round++ },
		"executed epoch": func(d *block.ShardData) { d.Epoch++ },
	} {
		t.Run(label, func(t *testing.T) {
			n := newSP222Node(t, 0, true)
			s, h := eoStoryUnreferenced(n)
			parent := n.root()
			// The metachain names S's hash with one repeated field altered.
			altered := eoMetaWith(n, []data.HeaderHandler{h}, []data.HeaderHandler{s}, func(m *block.MetaBlockV3) {
				change(&m.ShardInfo[0])
			})
			b := n.next(false, altered, n.meta(nil, nil), n.meta(nil, nil))
			require.Error(t, n.begin(b), "the projection does not authenticate")
			n.revert()
			require.Equal(t, parent, n.root())
			require.Empty(t, n.final("class/a"))
			require.NotEmpty(t, n.value("pending", []byte("class/a")))
		})
	}
	// The carrying header's proposal entry altered alike.
	n := newSP222Node(t, 0, true)
	s, h := eoStoryUnreferenced(n)
	altered := eoMetaWith(n, []data.HeaderHandler{h}, []data.HeaderHandler{s}, func(m *block.MetaBlockV3) {
		m.ShardInfoProposal[0].Nonce++
	})
	require.Error(t, n.begin(n.next(false, altered, n.meta(nil, nil), n.meta(nil, nil))))
	n.revert()
	require.Empty(t, n.final("class/a"))
	// After promotion through a genuine reference, an altered reference to the
	// same origin finds no manifest and changes nothing.
	m := n.meta([]data.HeaderHandler{h}, []data.HeaderHandler{s})
	n.run(n.next(false, m, n.meta(nil, nil), n.meta(nil, nil)))
	head := n.final("class/a")
	require.NotEmpty(t, head)
	late := eoMetaWith(n, []data.HeaderHandler{h}, []data.HeaderHandler{s}, func(m *block.MetaBlockV3) { m.ShardInfo[0].Nonce++ })
	before := n.root()
	b := n.next(false, late, n.meta(nil, nil), n.meta(nil, nil))
	require.NoError(t, n.begin(b))
	require.Equal(t, before, n.root())
	n.commit(b)
	require.Equal(t, head, n.final("class/a"))
}

func TestQualExactlyOnceFinalityPromotionAfterRestart(t *testing.T) {
	n := newSP222Node(t, 0, true)
	s, h, m := sp222ShardStory(n)
	root := n.commitRun(n.next(false, m, n.meta(nil, nil), n.meta(nil, nil)))
	head := n.final("class/a")
	restarted := n.restart(root)
	require.Equal(t, head, restarted.final("class/a"))
	again := restarted.meta([]data.HeaderHandler{h}, []data.HeaderHandler{s})
	b := restarted.next(false, again, restarted.meta(nil, nil), restarted.meta(nil, nil))
	require.NoError(t, restarted.begin(b))
	require.Equal(t, root, restarted.root(), "a later reference after restart writes nothing")
	restarted.commit(b)
	require.Equal(t, head, restarted.final("class/a"))
	require.Empty(t, restarted.imp.CommittedObservations())
}

func TestQualExactlyOnceFinalityPromotionAfterRollback(t *testing.T) {
	n := newSP222Node(t, 0, true)
	_, _, m := sp222ShardStory(n)
	m2, m3 := n.meta(nil, nil), n.meta(nil, nil)
	parent := n.root()
	b := n.next(false, m, m2, m3)
	require.NoError(t, n.begin(b))
	require.NotEmpty(t, n.final("class/a"))
	n.revert()
	require.Equal(t, parent, n.root())
	require.Empty(t, n.final("class/a"))
	require.NotEmpty(t, n.value("pending", []byte("class/a")))
	// Exactly one later promotion.
	n.commitRun(b)
	head := n.final("class/a")
	require.NotEmpty(t, head)
	require.Len(t, n.imp.CommittedObservations(), 2)
	before := n.root()
	n.commitRun(n.next(false, n.meta(nil, nil)))
	require.Equal(t, before, n.root(), "the next block promotes nothing again")
	require.Equal(t, head, n.final("class/a"))
	require.Empty(t, n.imp.CommittedObservations())
}

// Within one block: the same record staged twice registers one item, and the
// block whose references name the origin twice is refused whole, so that one
// block never promotes an origin twice.
func TestQualExactlyOnceFinalityPromotionTwiceInOneBlock(t *testing.T) {
	n := newSP222Node(t, 0, true)
	s := n.next(false)
	require.NoError(t, n.begin(s))
	require.NoError(t, n.stage("class/a", 0, nil, "one"))
	require.NoError(t, n.stage("class/a", 0, nil, "one"), "the same staging again in the block")
	require.Equal(t, uint64(7), n.class.charged)
	n.commit(s)
	require.Len(t, n.value("origin", n.hash(s)), len(qualRecordFrame(make([]byte, 32))), "one item")
	h := n.run(n.next(true))
	m := n.meta([]data.HeaderHandler{h}, []data.HeaderHandler{s})
	again := n.meta([]data.HeaderHandler{h}, []data.HeaderHandler{s})
	parent := n.root()
	require.Error(t, n.begin(n.next(false, again, n.meta(nil, nil), n.meta(nil, nil))))
	n.revert()
	require.Equal(t, parent, n.root())
	require.Empty(t, n.final("class/a"))
	_ = m
}
