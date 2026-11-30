package drwa

import (
	"encoding/binary"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/multiversx/mx-chain-go/common"
)

// SP2-17, two cases Lane H's independent model of the setup family's
// conditions on D8 (evidence/sp2_17_models_h_20261130/D8_setup_family/,
// MODEL.md 4d54df2d..., COMPARISON.md 6a835eea...) found untested.

// (a) Model R1 (readiness only while SETUP): a readiness acknowledgement
// presented after the metachain's lifecycle record is SETUP_SEALED is refused,
// as an ordinary refusal of the presentation, and nothing of the phase record
// changes. The control: the same presentation before the seal was credited
// (sp238SSealedOps presents every shard's readiness and then seals).
func TestQualSP238SReadinessAcknowledgementBehindTheSealIsRefused(t *testing.T) {
	o, ready, _ := sp238SSealedOps(t)
	w, token := o.m, o.i.token
	require.Equal(t, sp238SLifecycle(string(token), 1, "SETUP_SEALED"), o.lifecycle(), "the world is sealed")
	binding := sp238SReady(t, w.ceb)
	ackKey, stateKey := sp238SItemKey(convergenceAckPrefix, binding), sp238SItemKey(setupReadinessStatePrefix, binding)
	for id := uint32(0); id < 3; id++ {
		s := w.shard(id, 40+uint64(id), func(s *sp238SSetupShard) { s.deliver(s.setup(false).Function(), ready[id]) })
		root, journal := w.state()
		w.refused("a readiness acknowledgement behind the seal", func() error {
			return w.present("SETUP_READY_ACK", s, ackKey, [][]byte{s.evidence(t, stateKey)})
		})
		after, journalAfter := w.state()
		require.Equal(t, root, after, "shard %d: nothing written", id)
		require.Equal(t, journal, journalAfter, "shard %d", id)
	}
	_, err := w.origin.transition(token, "SETUP_READY_ACK")
	require.Error(t, err, "behind the seal the readiness phase has no instance")
}

// (b) The metachain's quiescence check (setupOrigin.go, verifyPhase
// Acknowledgement, quiescence: the item must be exactly {token, CEB epoch,
// count 0, the empty root}): a shard's quiescence item committing a non-zero
// count, or a zero count with a root that is not the empty one, is not
// credited. A shard as built cannot write such an item (its accumulator
// refuses an effect behind the seal), so the item is PLANTED, built in the
// product's form (setupShard.go setupQuiescenceStateItem) over the planted
// values. The control: the shard's own item is credited.
func TestQualSP238SQuiescenceItemOfANonZeroAccumulatorIsNotCredited(t *testing.T) {
	o, ready, seals := sp238SSealedOps(t)
	w, token := o.m, o.i.token
	quiescent := sp238SBinding(w.ceb, "DRWAQuiescenceAck", "SETUP_SEALED", "SETUP_SEALED", w.ceb.commitment(t))
	calls := w.open("DRWAQuiescenceAck")
	o.commit()
	tr, err := w.origin.transition(token, "DRWAQuiescenceAck")
	require.NoError(t, err)
	qAck, qState := sp238SItemKey(convergenceAckPrefix, quiescent), sp238SItemKey(setupQuiescenceStatePrefix, quiescent)
	const id = uint32(1)
	quiesced := func(nonce uint64, item []byte) *sp238SSetupShard {
		return w.shard(id, nonce, func(s *sp238SSetupShard) {
			function := s.setup(true).Function()
			s.deliver(function, ready[id])
			s.deliver(s.sealOwner(s.setup(false)).Function(), seals[id])
			s.deliver(function, calls[id])
			if item != nil {
				sp238Plant(t, s.node.store, qState, item)
			}
		})
	}
	planted := func(count uint64, root []byte) []byte {
		return sp226Hash(qualRecordFrame(quiescent, binary.BigEndian.AppendUint32(nil, id), token,
			binary.BigEndian.AppendUint64(nil, 1), binary.BigEndian.AppendUint64(nil, count), root))
	}
	// The planted form is the product's: with count 0 and the empty root it
	// is exactly the item the shard itself writes.
	own := quiesced(50, nil)
	require.Equal(t, planted(0, common.EmptyTrieHash), own.node.value(qState), "the planted form reproduces the shard's own item")
	for label, item := range map[string][]byte{
		"a count of one, the empty root":     planted(1, common.EmptyTrieHash),
		"a count of one, another root":       planted(1, sp226Hash([]byte("one effect"))),
		"a count of zero with another root":  planted(0, sp226Hash([]byte("not the empty root"))),
		"a count of zero with an empty root": planted(0, nil),
	} {
		s := quiesced(51, item)
		w.refused(label, func() error { return w.present("DRWAQuiescenceAck", s, qAck, [][]byte{s.evidence(t, qState)}) })
	}
	require.Zero(t, w.credited(tr), "no shard credited by a refused presentation")
	require.NoError(t, w.present("DRWAQuiescenceAck", own, qAck, [][]byte{own.evidence(t, qState)}), "the control: the shard's own item")
	require.Equal(t, 1, w.credited(tr))
}
