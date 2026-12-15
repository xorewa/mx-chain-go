package drwa

import (
	"bytes"
	"errors"
	"fmt"
	"testing"

	"github.com/multiversx/mx-chain-core-go/data"
	"github.com/stretchr/testify/require"
)

// SP2-69 campaign C5: exactly-once consumption by the finalized-result import.
//
// Target: FinalityImport BeginBlock/Stage/EndBlock/Final (finalityImport.go,
// pendingFinalRecords.go) driven through the SP2-22 shard node world
// (qual_sp222_finality_import_test.go): a real AccountsDB, real own-chain and
// metachain headers, a synthetic header-proof oracle.
//
// Generated sequences interleave staging blocks (with duplicate staging in the
// same block), carrying blocks, metachain blocks that name a carried origin,
// empty metachain blocks, late references to already promoted origins,
// reverted blocks (replacement), a source that fails for one block, and
// restarts from the committed root.
//
// Independent model (Part A 6.1 step 4; the SP2-22 promotion predicate as the
// existing qualification records it): the records staged in committed own
// block S become final exactly when a committed own block brings the highest
// referenced metachain nonce to at least nonce(M)+2, where M is the first
// metachain block that names S as executed with its carrying header H as
// proposed; promotion produces exactly one observation per record, ever; a
// final head never changes afterwards; a reverted block leaves the parent root
// and nothing final; a restart reads the same heads; a late reference to a
// promoted origin writes nothing.

type sp269Origin struct {
	header  data.HeaderHandler
	keys    []string
	carrier data.HeaderHandler
	meta    uint64 // nonce of the first naming metachain block; 0 = none
}

type sp269FinalityModel struct {
	origins  []*sp269Origin
	maxRef   uint64
	final    map[string][]byte
	observed map[string]int
	staged   map[string]bool
}

func (m *sp269FinalityModel) due(maxRef uint64) map[string]bool {
	out := map[string]bool{}
	for _, o := range m.origins {
		if o.meta != 0 && maxRef >= o.meta+2 {
			for _, k := range o.keys {
				out[k] = true
			}
		}
	}
	return out
}

func sp269RunFinality(t *testing.T, stream []byte, stats sp269Stats) {
	s := &sp269Stream{data: stream}
	n := newSP222Node(t, 0, true)
	m := &sp269FinalityModel{final: map[string][]byte{}, observed: map[string]int{}, staged: map[string]bool{}}
	var pending [][]byte // metachain hashes not yet referenced by a committed own block
	var pendingNonces []uint64
	var promotedRefs []*sp269Origin
	keyCounter := 0
	trace := &sp269Trace{}

	checkHeads := func(label string) {
		due := m.due(m.maxRef)
		for k := range m.staged {
			got := n.final(k)
			if due[k] {
				require.NotEmpty(t, got, "%s: %s due final\n%s", label, k, trace)
				if prev, ok := m.final[k]; ok {
					require.Equal(t, prev, got, "%s: a final head never changes\n%s", label, trace)
				}
				m.final[k] = got
			} else {
				require.Empty(t, got, "%s: %s not yet final\n%s", label, k, trace)
			}
		}
	}

	block := func(carry bool, stage []string, duplicate bool, revert bool, sourceFault bool) {
		refs := append([][]byte(nil), pending...)
		saved := append([]sp222Executed(nil), n.uncarried...)
		h := n.next(carry, refs...)
		parent := n.root()
		if sourceFault {
			n.src.failure = errors.New("injected source failure")
		}
		err := n.begin(h)
		n.src.failure = nil
		trace.add("block carry %v refs %d stage %v dup %v revert %v fault %v -> %v", carry, len(refs), stage, duplicate, revert, sourceFault, err)
		if err != nil {
			require.True(t, sourceFault, "only the injected fault may refuse a block\n%s", trace)
			n.revert()
			n.uncarried = saved
			require.Equal(t, parent, n.root(), "a refused block leaves the parent root\n%s", trace)
			stats.add("block/refused-by-fault")
			checkHeads("after refused block")
			return
		}
		for _, k := range stage {
			require.NoError(t, n.stage(k, 0, nil, "body of "+k), "%s", trace)
			if duplicate {
				require.NoError(t, n.stage(k, 0, nil, "body of "+k), "the same staging again in the block\n%s", trace)
			}
		}
		if revert {
			n.revert()
			n.uncarried = saved
			require.Equal(t, parent, n.root(), "a replaced block leaves the parent root\n%s", trace)
			stats.add("block/reverted")
			checkHeads("after replacement")
			return
		}
		n.commit(h)
		stats.add("block/committed")
		before := m.due(m.maxRef)
		for _, nonce := range pendingNonces {
			if nonce > m.maxRef {
				m.maxRef = nonce
			}
		}
		pending, pendingNonces = nil, nil
		if len(stage) > 0 {
			o := &sp269Origin{header: h, keys: stage}
			m.origins = append(m.origins, o)
			for _, k := range stage {
				m.staged[k] = true
			}
		}
		if carry {
			for _, e := range saved {
				for _, o := range m.origins {
					if o.carrier == nil && bytes.Equal(n.hash(o.header), e.hash) {
						o.carrier = h
					}
				}
			}
		}
		after := m.due(m.maxRef)
		// Exactly one observation for each newly due record, and none else.
		want := map[string]bool{}
		for k := range after {
			if !before[k] {
				want[k] = true
			}
		}
		observed := map[string]bool{}
		for _, o := range n.imp.CommittedObservations() {
			require.NotEmpty(t, o.Logs, "%s", trace)
			key := string(o.Logs[0].Topics[0])
			require.False(t, observed[key], "one observation per record in a block\n%s", trace)
			observed[key] = true
			m.observed[key]++
			require.Equal(t, 1, m.observed[key], "a record is promoted exactly once, ever\n%s", trace)
		}
		require.Equal(t, want, observed, "observations are exactly the newly promoted records\n%s", trace)
		if len(want) > 0 {
			stats.add("promotion")
		}
		checkHeads("after commit")
	}

	for step := 0; !s.exhausted(); step++ {
		switch op := s.intn(16); {
		case op < 4: // a staging block
			var stage []string
			for i := 0; i < 1+s.intn(2); i++ {
				stage = append(stage, fmt.Sprintf("class/k%d", keyCounter))
				keyCounter++
			}
			block(false, stage, s.intn(4) == 0, s.intn(4) == 0, false)
		case op < 7: // a carrying block
			block(true, nil, false, s.intn(5) == 0, s.intn(8) == 0)
		case op < 9: // a plain block (references, if any)
			block(false, nil, false, s.intn(5) == 0, s.intn(8) == 0)
		case op < 12: // a metachain block naming a carried, not yet named origin
			if len(pending) >= 3 {
				break
			}
			var carrier data.HeaderHandler
			var executed []data.HeaderHandler
			var named []*sp269Origin
			for _, o := range m.origins {
				if o.carrier != nil && o.meta == 0 && (carrier == nil || o.carrier == carrier) {
					carrier = o.carrier
					executed = append(executed, o.header)
					named = append(named, o)
				}
			}
			if carrier == nil {
				break
			}
			hash := n.meta([]data.HeaderHandler{carrier}, executed)
			for _, o := range named {
				o.meta = n.metaTip.Nonce
			}
			pending, pendingNonces = append(pending, hash), append(pendingNonces, n.metaTip.Nonce)
			trace.add("meta %d names %d origins", n.metaTip.Nonce, len(named))
			stats.add("meta/naming")
		case op < 14: // an empty metachain block
			if len(pending) >= 3 {
				break
			}
			hash := n.meta(nil, nil)
			pending, pendingNonces = append(pending, hash), append(pendingNonces, n.metaTip.Nonce)
			trace.add("meta %d empty", n.metaTip.Nonce)
		case op == 14: // a late reference to an already promoted origin
			if len(pending) >= 3 {
				break
			}
			due := m.due(m.maxRef)
			promotedRefs = promotedRefs[:0]
			for _, o := range m.origins {
				if o.meta != 0 && len(o.keys) > 0 && due[o.keys[0]] {
					promotedRefs = append(promotedRefs, o)
				}
			}
			if len(promotedRefs) == 0 {
				break
			}
			o := promotedRefs[s.intn(len(promotedRefs))]
			hash := n.meta([]data.HeaderHandler{o.carrier}, []data.HeaderHandler{o.header})
			pending, pendingNonces = append(pending, hash), append(pendingNonces, n.metaTip.Nonce)
			trace.add("meta %d late reference", n.metaTip.Nonce)
			stats.add("meta/late-reference")
		default: // restart from the committed root
			root, uncarried := n.root(), n.uncarried
			n = n.restart(root)
			n.uncarried = uncarried
			trace.add("restart")
			stats.add("restart")
			checkHeads("after restart")
		}
	}
}

// TestQualSP269FinalityExactlyOnceCampaign is the recorded seeded budget of C5.
func TestQualSP269FinalityExactlyOnceCampaign(t *testing.T) {
	seeds, stream := sp269Budget(48, 1024)
	stats := sp269Stats{}
	for seed := 0; seed < seeds; seed++ {
		data := sp269SeedStream("finality-exactly-once", uint64(seed), stream)
		t.Run(fmt.Sprintf("seed-%d", seed), func(t *testing.T) { sp269RunFinality(t, data, stats) })
	}
	t.Logf("finality exactly-once: %d seeds x %d stream bytes; outcomes: %s", seeds, stream, stats)
}

// FuzzSP269FinalityExactlyOnce is the coverage-guided form of campaign C5.
func FuzzSP269FinalityExactlyOnce(f *testing.F) {
	for seed := 0; seed < 4; seed++ {
		f.Add(sp269SeedStream("finality-exactly-once", uint64(seed), 256))
	}
	f.Fuzz(func(t *testing.T, data []byte) {
		if len(data) > 1024 {
			data = data[:1024]
		}
		sp269RunFinality(t, data, nil)
	})
}
