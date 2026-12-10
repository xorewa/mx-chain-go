package drwa

import (
	"bytes"
	"encoding/binary"
	"testing"

	"github.com/stretchr/testify/require"
)

func requireReplicaRefusal(n *sp226Node, label string, run func() error) {
	n.t.Helper()
	n.refused(label, func() error {
		err := run()
		require.Equal(n.t, errCurrentLocalDependency, err, label)
		return err
	})
}

func TestReplicaWriterCanonicalIdentity(t *testing.T) {
	store := qualRegistrationStore(t, 0)
	gate := sp238Gate(t, store)
	n := &sp226Node{t: t, store: store, gate: gate}
	ceb := sp238NewCEB(t, sp226Token, 1, "burn-and-retire", nil)
	token := ceb.body.token
	requireReplicaRefusal(n, "body identity must match the requested epoch", func() error {
		hash, err := gate.installBody(token, 2, ceb.raw)
		require.Nil(t, hash)
		return err
	})
	hash, err := gate.installBody(token, 1, ceb.raw)
	require.NoError(t, err)
	require.Equal(t, ceb.hash, hash)
	requireReplicaRefusal(n, "pointer hash must match the stored body", func() error {
		return gate.installCurrent(token, 1, sp226Hash([]byte("different record")))
	})
	require.NoError(t, gate.installCurrent(token, 1, hash))
	n.unchanged("canonical body duplicate", func() error {
		again, e := gate.installBody(token, 1, ceb.raw)
		require.Equal(t, hash, again)
		return e
	})
	n.unchanged("canonical pointer duplicate", func() error {
		return gate.installCurrent(token, 1, hash)
	})
	for i, reference := range ceb.references {
		require.NoError(t, gate.installDependency(reference, ceb.materials[i]))
	}
	require.NoError(t, gate.VerifyCurrent(token, 1, hash, ceb.commitment(t)))
}

func TestReplicaWriterRequiresAdmittedIdentity(t *testing.T) {
	n := sp226NodeNew(t)
	token := []byte(sp226Token)
	body := sp226Body(1)
	hash, err := n.gate.installBody(token, 1, body)
	require.NoError(t, err)
	require.Equal(t, sp226Hash(body), hash)

	// A refused validation must not publish a pointer, including when the
	// bytes of the body's immutable record have already been retained.
	n.decoder.currentErr = errCurrentLocalDependency
	requireReplicaRefusal(n, "identity validation failed", func() error {
		return n.gate.installCurrent(token, 1, hash)
	})
	n.decoder.currentErr = nil
	require.NoError(t, n.gate.installCurrent(token, 1, hash))

	// No decoder is not an admissible identity decision.
	gate := &LocalDependencyGate{codec: n.gate.codec}
	requireReplicaRefusal(n, "missing decoder for body", func() error {
		h, e := gate.installBody(token, 1, bytes.Clone(body))
		require.Nil(t, h)
		return e
	})
	requireReplicaRefusal(n, "missing decoder for pointer", func() error {
		return gate.installCurrent(token, 1, hash)
	})
}

func TestReplicaWriterDecoderEpochIdentity(t *testing.T) {
	store := qualRegistrationStore(t, 0)
	gate := sp238Gate(t, store)
	n := &sp226Node{t: t, store: store, gate: gate}
	ceb := sp238NewCEB(t, sp226Token, 1, "burn-and-retire", nil)
	decoder, err := newCEBDecoder(gate.codec)
	require.NoError(t, err)
	root, journal := n.root(), store.JournalLen()

	// A canonical record is accepted only with its own epoch.
	pointer, err := gate.codec.frame(binary.BigEndian.AppendUint64(nil, 1), ceb.hash)
	require.NoError(t, err)
	require.NoError(t, decoder.VerifyCurrent(ceb.body.token, pointer, ceb.raw))
	otherEpoch, err := gate.codec.frame(binary.BigEndian.AppendUint64(nil, 2), ceb.hash)
	require.NoError(t, err)
	require.ErrorIs(t, decoder.VerifyCurrent(ceb.body.token, otherEpoch, ceb.raw), errCEBBody)
	require.Equal(t, root, n.root())
	require.Equal(t, journal, store.JournalLen())
}

func TestReplicaWriterChecksFirstPointerHashBeforeDecoder(t *testing.T) {
	n := sp226NodeNew(t)
	token, body := []byte(sp226Token), sp226Body(1)
	hash, err := n.gate.installBody(token, 1, body)
	require.NoError(t, err)
	require.Equal(t, sp226Hash(body), hash)
	before := n.decoder.currents

	// The writer checks its own stored bytes before requesting identity validation.
	requireReplicaRefusal(n, "first pointer names a different body hash", func() error {
		return n.gate.installCurrent(token, 1, sp226Hash([]byte("different record")))
	})
	require.Equal(t, before, n.decoder.currents, "invalid hash must not reach the decoder")
	require.NoError(t, n.gate.installCurrent(token, 1, hash))
	require.Equal(t, before+1, n.decoder.currents, "canonical hash reaches the identity decoder")
}
