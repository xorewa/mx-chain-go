package drwa

import (
	"bytes"
	"errors"
	"slices"
	"testing"

	"github.com/multiversx/mx-chain-core-go/data/block"
	"github.com/multiversx/mx-chain-core-go/marshal"
	"github.com/multiversx/mx-chain-go/vm"
	"github.com/stretchr/testify/require"
)

// Exactly-once consumption (Part A 6.1, Rollback/recovery row: "duplicates,
// restart, pruning and replacement preserve canonical identity and replay
// rules"). These helpers build the presentation variants the consumer tests
// use. Every variant differs from a genuine presentation only in a field that
// the consumer's recorded identity does not take from the authenticated
// header: an encoding, an arrival order, a field a proof repeats from its
// header, or a claim the presenter makes. The worlds, stores, readers and
// consumers are the existing production code and test worlds; the header
// proof oracle of the canonical fixture is synthetic, as in those worlds.

// eoState is the store's current root and journal length.
func eoState(t *testing.T, store *qualNativeStore) ([]byte, int) {
	t.Helper()
	root, err := store.RootHash()
	require.NoError(t, err)
	return bytes.Clone(root), store.JournalLen()
}

// eoUnchanged runs a presentation that must succeed without writing: the root
// and the journal length after it are the ones before it.
func eoUnchanged(t *testing.T, store *qualNativeStore, label string, run func() error) {
	t.Helper()
	root, journal := eoState(t, store)
	require.NoError(t, run(), label)
	after, journalAfter := eoState(t, store)
	require.Equal(t, root, after, label+": nothing written")
	require.Equal(t, journal, journalAfter, label+": nothing journalled")
}

// eoRefused runs a presentation that must be refused without writing. The
// refusal is driven by the presentation's content, so it is an ordinary
// refusal: never vm.ErrDRWAExecution (owner rule 77 A).
func eoRefused(t *testing.T, store *qualNativeStore, label string, run func() error) {
	t.Helper()
	root, journal := eoState(t, store)
	err := run()
	require.Error(t, err, label)
	require.False(t, errors.Is(err, vm.ErrDRWAExecution), label+": an ordinary refusal")
	after, journalAfter := eoState(t, store)
	require.Equal(t, root, after, label+": nothing written")
	require.Equal(t, journal, journalAfter, label+": nothing journalled")
}

// eoReencoded is the same protobuf message with one more, unknown field: a
// decoder that skips unknown fields reads the same header from other bytes.
func eoReencoded(raw []byte) []byte {
	// Field 127, varint, value 1.
	return append(bytes.Clone(raw), 0xf8, 0x07, 0x01)
}

// eoProof re-encodes a native header proof after change.
func eoProof(t *testing.T, raw []byte, change func(*block.HeaderProof)) []byte {
	t.Helper()
	m := &marshal.GogoProtoMarshalizer{}
	p := &block.HeaderProof{}
	require.NoError(t, m.Unmarshal(p, raw))
	change(p)
	out, err := m.Marshal(p)
	require.NoError(t, err)
	return out
}

// eoProofVariants are the header proof's fields that repeat its header's
// identity, each altered alone: nonce, round, epoch, shard and the
// start-of-epoch flag.
func eoProofVariants() map[string]func(*block.HeaderProof) {
	return map[string]func(*block.HeaderProof){
		"proof nonce":          func(p *block.HeaderProof) { p.HeaderNonce++ },
		"proof round":          func(p *block.HeaderProof) { p.HeaderRound++ },
		"proof epoch":          func(p *block.HeaderProof) { p.HeaderEpoch++ },
		"proof shard":          func(p *block.HeaderProof) { p.HeaderShardId++ },
		"proof start of epoch": func(p *block.HeaderProof) { p.IsStartOfEpoch = !p.IsStartOfEpoch },
		"proof header hash":    func(p *block.HeaderProof) { p.HeaderHash = bytes.Repeat([]byte{9}, len(p.HeaderHash)) },
	}
}

// eoWitnessVariants are witnesses that differ from w only in an encoding or a
// field a proof repeats from its header. None authenticates.
func eoWitnessVariants(t *testing.T, w canonicalResultWitness) map[string]canonicalResultWitness {
	t.Helper()
	out := map[string]canonicalResultWitness{}
	with := func(label string, change func(*canonicalResultWitness)) {
		c := cloneCanonicalResultWitness(w)
		change(&c)
		out[label] = c
	}
	with("executed header re-encoded", func(c *canonicalResultWitness) { c.Account.ExecutedHeader = eoReencoded(c.Account.ExecutedHeader) })
	with("carrying header re-encoded", func(c *canonicalResultWitness) { c.Account.Header = eoReencoded(c.Account.Header) })
	with("metachain header re-encoded", func(c *canonicalResultWitness) { c.MetaHeaders[0] = eoReencoded(c.MetaHeaders[0]) })
	for label, change := range eoProofVariants() {
		change := change
		with("carrying header "+label, func(c *canonicalResultWitness) { c.HeaderProof = eoProof(t, c.HeaderProof, change) })
		with("metachain header "+label, func(c *canonicalResultWitness) { c.MetaProofs[0] = eoProof(t, c.MetaProofs[0], change) })
	}
	with("metachain proofs swapped", func(c *canonicalResultWitness) {
		c.MetaProofs[0], c.MetaProofs[1] = c.MetaProofs[1], c.MetaProofs[0]
	})
	return out
}

// eoSameIdentity are witnesses with the same authenticated content as w in
// other bytes or another order: the proofs carry no identity of their own, so
// a re-encoded proof is the same proof, and the metachain headers are looked
// up by hash, whatever their arrival order.
func eoSameIdentity(w canonicalResultWitness) map[string]canonicalResultWitness {
	proof := cloneCanonicalResultWitness(w)
	proof.HeaderProof = eoReencoded(proof.HeaderProof)
	meta := cloneCanonicalResultWitness(w)
	meta.MetaProofs[0] = eoReencoded(meta.MetaProofs[0])
	return map[string]canonicalResultWitness{
		"metachain headers in reverse order": eoReordered(w),
		"carrying header proof re-encoded":   proof,
		"metachain header proof re-encoded":  meta,
	}
}

// eoReordered is w with its metachain headers and their proofs in reverse
// arrival order: the same authenticated content.
func eoReordered(w canonicalResultWitness) canonicalResultWitness {
	c := cloneCanonicalResultWitness(w)
	slices.Reverse(c.MetaHeaders)
	slices.Reverse(c.MetaProofs)
	return c
}
