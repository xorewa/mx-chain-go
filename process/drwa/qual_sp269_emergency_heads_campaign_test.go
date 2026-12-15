package drwa

import (
	"bytes"
	"encoding/binary"
	"fmt"
	"testing"

	"github.com/multiversx/mx-chain-core-go/core"
	"github.com/stretchr/testify/require"
)

// SP2-69 campaign C6: token emergency heads on the metachain.
//
// Target: EmergencyHeadOwner StageToken/Admit/VerifyPromotion/CurrentHead
// (emergencyHeads.go) through the real finality import, with the synthetic
// policy and the SP2-27 scoped-authority constitution of the existing F1
// world (qual_f1_emergency_heads_test.go). Add and release proposals carry
// real roster signatures whenever the owner forms a candidate at all.
//
// Independent model (the component contract; SP2-54 experimental form): the
// first head is an inactive initialization at the profile's first version,
// only in SETUP at CEB epoch 1; every later head is the exact next version of
// the current head, names its version and restriction identifier and keeps
// its profile; add keeps every active bit and is active; release clears at
// least one bit of an active head and sets none; masks stay within the token
// bits; FAIL_SAFE admits only add; a pending candidate blocks any other stage;
// a refused stage writes nothing; a reverted block leaves the head; only
// finality promotion changes the current head.

type sp269Head struct {
	version, mask uint64
	id            []byte
}

// sp269EmergencySign is the F1 world's signer, except that a proposal the
// owner refuses to form keeps a placeholder authorization (it is refused
// before any signature is read).
func sp269EmergencySign(w *f1EmergencyNode, p EmergencyHeadProposal) EmergencyHeadProposal {
	t := w.n.t
	p.Authorization = []byte("placeholder")
	c, _, err := w.o.proposal(p)
	if err != nil {
		return p
	}
	c.authorization = nil
	raw, err := w.o.encodeCandidate(c)
	if err != nil {
		// A head outside the profile's token bits has no canonical encoding.
		return p
	}
	key, err := w.o.key(p.EmergencyHeadSubject)
	require.NoError(t, err)
	digest := w.o.codec.hasher.Compute(string(raw))
	w.f.r = w.o.args.ScopedAuthority.request(key, p.Operation, digest, w.n.self)
	w.f.s.v.lrc = w.p.context.Lifecycle
	w.f.s.v.plane = w.p.context.Plane
	w.f.bindRequest()
	wants := []scopedAuthorityRequirement{{scopedEA, "add", scopedCurrent}}
	if p.Operation == EmergencyRelease {
		wants = []scopedAuthorityRequirement{{scopedPA, "release", scopedCurrent}, {scopedPR, "release", scopedCurrent}}
		if w.f.s.v.highImpact {
			wants = append(wants, scopedAuthorityRequirement{scopedATA, "release", scopedCurrent})
		}
	}
	proofs := w.f.sign(t, wants)
	var frames [][]byte
	for _, proof := range proofs {
		var indexes [][]byte
		for _, i := range proof.indices {
			indexes = append(indexes, binary.BigEndian.AppendUint64(nil, i))
		}
		i, e := w.o.codec.frame(indexes...)
		require.NoError(t, e)
		sigs, e := w.o.codec.frame(proof.signatures...)
		require.NoError(t, e)
		b, e := w.o.codec.frame(proof.id, proof.hash, binary.BigEndian.AppendUint64(nil, proof.version), binary.BigEndian.AppendUint64(nil, uint64(proof.notBefore)), binary.BigEndian.AppendUint64(nil, uint64(proof.until)), i, sigs)
		require.NoError(t, e)
		frames = append(frames, b)
	}
	p.Authorization, err = w.o.codec.frame(frames...)
	require.NoError(t, err)
	return p
}

func sp269Mask(s *sp269Stream, head *sp269Head) uint64 {
	var cur uint64
	if head != nil {
		cur = head.mask
	}
	switch s.intn(8) {
	case 0:
		return 0
	case 1:
		return cur
	case 2:
		return cur | 1<<uint(s.intn(6))
	case 3:
		return cur &^ (1 << uint(s.intn(6)))
	case 4:
		return cur | 0x40
	case 5:
		return cur & uint64(s.intn(64))
	default:
		return uint64(s.intn(64))
	}
}

func sp269ExpectEmergency(head *sp269Head, op string, mask, prevVersion uint64, prevID []byte, plane string, epoch uint64, authorised bool) bool {
	if !authorised || mask&^0x3f != 0 || !(plane == "NORMAL" || plane == "FAIL_SAFE" && op == EmergencyAdd) {
		return false
	}
	if head == nil {
		return op == EmergencyInitialize && mask == 0 && prevVersion == 0 && len(prevID) == 0 && epoch == 1
	}
	if prevVersion != head.version || !bytes.Equal(prevID, head.id) {
		return false
	}
	switch op {
	case EmergencyAdd:
		return mask != 0 && mask&head.mask == head.mask
	case EmergencyRelease:
		return head.mask != 0 && mask != head.mask && mask&head.mask == mask
	}
	return false
}

func sp269RunEmergency(t *testing.T, stream []byte, stats sp269Stats) {
	s := &sp269Stream{data: stream}
	all := qualSP227Rosters(t)
	evidence := &f1EmergencyEvidence{shards: map[uint32]*EmergencyHeadOwner{}}
	w := f1EmergencyNew(t, core.MetachainShardId, evidence, all)
	evidence.meta = w.o
	token := []byte("RWA-abcdef")
	subject := EmergencyHeadSubject{Token: token, Scope: EmergencyTokenScope, Subject: token}
	var head *sp269Head
	trace := &sp269Trace{}
	ops := []string{EmergencyInitialize, EmergencyAdd, EmergencyRelease, "replace"}
	for round := 0; !s.exhausted(); round++ {
		plane, epoch := "NORMAL", uint64(1)
		if s.intn(6) == 0 {
			plane = "FAIL_SAFE"
		}
		if s.intn(8) == 0 {
			epoch = 2
		}
		w.p.context.Plane, w.p.context.CEBEpoch = plane, epoch
		b := w.n.next(false)
		require.NoError(t, w.n.begin(b))
		var accepted *sp269Head
		for attempt := 0; attempt < 1+s.intn(3); attempt++ {
			op := ops[s.intn(len(ops))]
			if head == nil && s.bool() {
				op = EmergencyInitialize
			}
			mask := sp269Mask(s, head)
			if op == EmergencyRelease && head != nil && head.mask != 0 && s.bool() {
				mask = head.mask & uint64(s.intn(64)) &^ (head.mask & -head.mask) // a strict subset
			}
			p := EmergencyHeadProposal{EmergencyHeadSubject: subject, Operation: op, Mask: mask,
				AuthorityVersion: []byte("synthetic-current"), Authorization: []byte("fixture-inception")}
			if head != nil {
				p.PreviousVersion, p.PreviousID = head.version, bytes.Clone(head.id)
			}
			switch s.intn(10) {
			case 0:
				p.PreviousVersion++
			case 1:
				p.PreviousID = bytes.Repeat([]byte{3}, 32)
			}
			authorised := true
			if s.intn(10) == 0 {
				p.AuthorityVersion = []byte("synthetic-stale")
				authorised = false
			}
			if op != EmergencyInitialize {
				p = sp269EmergencySign(w, p)
			}
			denied := s.intn(10) == 0
			if denied {
				authorised = false
			}
			want := accepted == nil && sp269ExpectEmergency(head, op, mask, p.PreviousVersion, p.PreviousID, plane, epoch, authorised)
			trace.add("round %d plane %s epoch %d %s mask %#x prev %d head %+v pending %v auth %v -> %v",
				round, plane, epoch, op, mask, p.PreviousVersion, head, accepted != nil, authorised, want)
			root, journal := w.n.root(), w.n.faults.JournalLen()
			w.p.denied = denied
			err := w.stage(p)
			w.p.denied = false
			require.Equal(t, want, err == nil, "emergency campaign counterexample\n%s\nerr=%v", trace, err)
			stats.add(fmt.Sprintf("stage/%s/accept=%v", op, want))
			if err != nil {
				require.Equal(t, root, w.n.root(), "a refused stage writes nothing\n%s", trace)
				require.Equal(t, journal, w.n.faults.JournalLen(), "%s", trace)
				continue
			}
			version := uint64(1)
			if head != nil {
				version = head.version + 1
			}
			accepted = &sp269Head{version: version, mask: mask}
		}
		if s.intn(4) == 0 {
			w.n.revert()
			trace.add("round %d reverted", round)
			stats.add("round/reverted")
		} else {
			w.finalize(b)
			if accepted != nil {
				head = accepted
			}
			stats.add("round/finalized")
		}
		got, err := w.o.CurrentHead(subject)
		require.NoError(t, err, "%s", trace)
		if head == nil {
			require.Nil(t, got, "no head before a finalized initialization\n%s", trace)
			continue
		}
		require.NotNil(t, got, "%s", trace)
		require.Equal(t, head.version, got.Version, "current version\n%s", trace)
		require.Equal(t, head.mask, got.Mask, "current mask\n%s", trace)
		require.Equal(t, head.mask != 0, got.Active, "%s", trace)
		if head.id != nil && got.Version == head.version {
			require.Equal(t, head.id, got.RestrictionID, "%s", trace)
		}
		head.id = bytes.Clone(got.RestrictionID)
	}
}

// TestQualSP269EmergencyHeadsCampaign is the recorded seeded budget of C6.
func TestQualSP269EmergencyHeadsCampaign(t *testing.T) {
	seeds, stream := sp269Budget(48, 1024)
	stats := sp269Stats{}
	for seed := 0; seed < seeds; seed++ {
		data := sp269SeedStream("emergency-heads", uint64(seed), stream)
		t.Run(fmt.Sprintf("seed-%d", seed), func(t *testing.T) { sp269RunEmergency(t, data, stats) })
	}
	t.Logf("emergency heads: %d seeds x %d stream bytes; outcomes: %s", seeds, stream, stats)
}
