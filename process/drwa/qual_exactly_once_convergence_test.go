package drwa

import (
	"encoding/binary"
	"testing"

	"github.com/stretchr/testify/require"
)

// Exactly-once consumption of a shard's canonical-final phase acknowledgement
// by the metachain convergence host (convergenceRecords.prepareAcknowledgement
// over ConvergenceHost.VerifyAck), and of the phase's creation and completion
// receipts. The recorded identity of a credit is the phase record key (family,
// action, phase, lineage: node-held) and the shard's slot in the node-held
// required set; the credited entry is the hash of {binding, shard, executed
// header hash}. The shard is the one of the executed header the reader
// authenticated, and the executed header hash is the one the metachain's
// ShardInfo names. No component is taken from an unbound field.

type eoPhase struct {
	w       *sp223World
	tr      convergenceTransition
	binding []byte
}

func eoPhaseNew(t *testing.T) *eoPhase {
	t.Helper()
	w := sp223New(t, sp223Ample())
	tr := w.transition(ConvergenceFamilySetup, "SETUP_READY_ACK", 31, true)
	require.NoError(t, w.records.create(tr))
	_, err := w.store.Commit()
	require.NoError(t, err)
	return &eoPhase{w: w, tr: tr, binding: w.binding(tr)}
}

// entries returns the credited entry of every slot of the phase.
func (p *eoPhase) entries(t *testing.T) [][]byte {
	t.Helper()
	_, progress, err := p.w.records.observe(p.tr)
	require.NoError(t, err)
	return progress.acks
}

func (p *eoPhase) credited(t *testing.T) int {
	t.Helper()
	count := 0
	for _, entry := range p.entries(t) {
		if len(entry) != 0 {
			count++
		}
	}
	return count
}

// entry is the independently framed credit of shard from executed header origin.
func (p *eoPhase) entry(shard uint32, origin []byte) []byte {
	return p.w.hasher.Compute(string(qualRecordFrame(p.binding, binary.BigEndian.AppendUint32(nil, shard), origin)))
}

func (p *eoPhase) present(a *sp223Ack, shard uint32, origin []byte, w canonicalResultWitness) error {
	p.w.enter(a)
	return p.w.records.acknowledge(p.tr, shard, origin, sp223Evidence(p.w.t, w))
}

func TestQualExactlyOnceConvergenceAckDuplicateWritesNothing(t *testing.T) {
	p := eoPhaseNew(t)
	a := sp223Acknowledge(t, 1, 40, p.binding)
	require.NoError(t, p.w.deliver(p.tr, a))
	require.Equal(t, 1, p.credited(t))
	_, err := p.w.store.Commit()
	require.NoError(t, err)
	eoUnchanged(t, p.w.store, "the same evidence again", func() error { return p.w.deliver(p.tr, a) })
	require.Equal(t, 1, p.credited(t))
	require.Equal(t, p.entry(1, a.origin), p.entries(t)[1])
}

func TestQualExactlyOnceConvergenceAckUnboundFieldsNeverCreditAgain(t *testing.T) {
	p := eoPhaseNew(t)
	a := sp223Acknowledge(t, 1, 40, p.binding)
	require.NoError(t, p.w.deliver(p.tr, a))
	_, err := p.w.store.Commit()
	require.NoError(t, err)
	good := a.witness(t, p.binding)

	// The same authenticated content in other bytes or another arrival order
	// is the same credit: authenticated, then nothing.
	for label, w := range eoSameIdentity(good) {
		eoUnchanged(t, p.w.store, label, func() error { return p.present(a, 1, a.origin, w) })
	}
	// Re-encodings and proof fields that repeat the header: refused.
	for label, w := range eoWitnessVariants(t, good) {
		eoRefused(t, p.w.store, label, func() error { return p.present(a, 1, a.origin, w) })
		eoRefused(t, p.w.store, label+", origin of its own bytes", func() error {
			return p.present(a, 1, p.w.hasher.Compute(string(w.Account.ExecutedHeader)), w)
		})
	}
	// The presenter's claims: another shard, another executed header hash.
	for _, shard := range []uint32{0, 2} {
		eoRefused(t, p.w.store, "claimed as another shard", func() error { return p.present(a, shard, a.origin, good) })
	}
	eoRefused(t, p.w.store, "another claimed executed header", func() error {
		return p.present(a, 1, p.w.hasher.Compute("another header"), good)
	})
	// Evidence framing changed.
	eoRefused(t, p.w.store, "evidence with a trailing byte", func() error {
		p.w.enter(a)
		return p.w.records.acknowledge(p.tr, 1, a.origin, append(sp223Evidence(t, good), 0))
	})
	// The same item, final in a later executed header of the same shard (other
	// nonce): the slot is credited with another header; never a second credit.
	later := sp223Acknowledge(t, 1, 41, p.binding)
	eoRefused(t, p.w.store, "the same item in a later executed header", func() error { return p.w.deliver(p.tr, later) })
	require.Equal(t, 1, p.credited(t))
	require.Equal(t, p.entry(1, a.origin), p.entries(t)[1])
}

func TestQualExactlyOnceConvergenceAckAfterRestart(t *testing.T) {
	p := eoPhaseNew(t)
	a := sp223Acknowledge(t, 1, 40, p.binding)
	require.NoError(t, p.w.deliver(p.tr, a))
	p.w.restart()
	eoUnchanged(t, p.w.store, "the same evidence after restart", func() error { return p.w.deliver(p.tr, a) })
	eoRefused(t, p.w.store, "a later header after restart", func() error {
		return p.w.deliver(p.tr, sp223Acknowledge(t, 1, 41, p.binding))
	})
	require.Equal(t, 1, p.credited(t))
	require.Equal(t, p.entry(1, a.origin), p.entries(t)[1])
}

func TestQualExactlyOnceConvergenceAckAfterRollback(t *testing.T) {
	p := eoPhaseNew(t)
	root, snapshot := eoState(t, p.w.store)
	a, later := sp223Acknowledge(t, 1, 40, p.binding), sp223Acknowledge(t, 1, 41, p.binding)
	require.NoError(t, p.w.deliver(p.tr, a))
	require.Equal(t, 1, p.credited(t))
	// The block that carried the first credit is replaced.
	require.NoError(t, p.w.store.RevertToSnapshot(snapshot))
	after, _ := eoState(t, p.w.store)
	require.Equal(t, root, after)
	require.Zero(t, p.credited(t))
	// Exactly one later consumption succeeds.
	require.NoError(t, p.w.deliver(p.tr, later))
	eoUnchanged(t, p.w.store, "the same later evidence again", func() error { return p.w.deliver(p.tr, later) })
	eoRefused(t, p.w.store, "the first evidence after the later credit", func() error { return p.w.deliver(p.tr, a) })
	require.Equal(t, 1, p.credited(t))
	require.Equal(t, p.entry(1, later.origin), p.entries(t)[1])
}

func TestQualExactlyOnceConvergenceAckTwiceInOneBlock(t *testing.T) {
	p := eoPhaseNew(t)
	a, later := sp223Acknowledge(t, 1, 40, p.binding), sp223Acknowledge(t, 1, 41, p.binding)
	// Two presentations, each in its own call journal, no commit between.
	require.NoError(t, p.w.deliver(p.tr, a))
	eoUnchanged(t, p.w.store, "the second in the same block", func() error { return p.w.deliver(p.tr, a) })
	eoRefused(t, p.w.store, "another header in the same block", func() error { return p.w.deliver(p.tr, later) })
	_, err := p.w.store.Commit()
	require.NoError(t, err)
	require.Equal(t, 1, p.credited(t))
	require.Equal(t, p.entry(1, a.origin), p.entries(t)[1])
}

// The phase's creation receipt is keyed on the phase identity alone; the
// completion's parent receipt likewise. A creation of the same identity with
// other binding coordinates, a repeat after the progress record is gone, and
// a second completion never create or complete twice.
func TestQualExactlyOnceConvergenceCreationAndCompletion(t *testing.T) {
	p := eoPhaseNew(t)
	key, _, err := p.w.records.encode(p.tr)
	require.NoError(t, err)

	// Duplicate creation: the existing consistent phase is left alone.
	eoUnchanged(t, p.w.store, "the same creation again", func() error { return p.w.records.create(p.tr) })
	// The same identity with a coordinate the identity does not name (the
	// version, the target): the record key is the same, the binding is not.
	for label, change := range map[string]func(*convergenceTransition){
		"another version": func(c *convergenceTransition) { c.version++ },
		"another target":  func(c *convergenceTransition) { c.target = p.w.hasher.Compute("another target") },
	} {
		other := p.tr
		change(&other)
		p.w.admit(other)
		otherKey, _, encodeErr := p.w.records.encode(other)
		require.NoError(t, encodeErr)
		require.Equal(t, key, otherKey, label)
		eoRefused(t, p.w.store, label, func() error { return p.w.records.create(other) })
	}
	// The progress record lost: the retained creation receipt refuses re-creation.
	qualRecordPut(t, p.w.store, key, nil)
	_, err = p.w.store.Commit()
	require.NoError(t, err)
	eoRefused(t, p.w.store, "re-creation without the progress record", func() error { return p.w.records.create(p.tr) })
	p.w.restart()
	eoRefused(t, p.w.store, "re-creation after restart", func() error { return p.w.records.create(p.tr) })

	// Completion: once.
	q := eoPhaseNew(t)
	for _, a := range sp223Acks(t, 51, q.binding) {
		require.NoError(t, q.w.deliver(q.tr, a))
	}
	_, snapshot := eoState(t, q.w.store)
	require.NoError(t, q.w.records.complete(q.tr))
	eoUnchanged(t, q.w.store, "the same completion again", func() error { return q.w.records.complete(q.tr) })
	require.NoError(t, q.w.store.RevertToSnapshot(snapshot))
	require.NoError(t, q.w.records.complete(q.tr), "after rollback, exactly one completion")
	eoUnchanged(t, q.w.store, "completion again in the same block", func() error { return q.w.records.complete(q.tr) })
	q.w.restart()
	eoUnchanged(t, q.w.store, "completion after restart", func() error { return q.w.records.complete(q.tr) })
	_, progress, err := q.w.records.observe(q.tr)
	require.NoError(t, err)
	require.Equal(t, "COMPLETE", progress.status)
}
