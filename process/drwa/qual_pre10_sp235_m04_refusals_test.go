package drwa

import (
	"bytes"
	"encoding/binary"
	"errors"
	"testing"

	vmcommon "github.com/multiversx/mx-chain-vm-common-go"
	"github.com/stretchr/testify/require"
)

// Detached codec validation only: none of the rejected bytes is installed.
func TestQualPre10SP235M04DecoderRefusals(t *testing.T) {
	codec := sp238CEBCodec(t)
	decoder, err := newCEBDecoder(codec)
	require.NoError(t, err)
	ceb := sp238NewCEB(t, "TOKEN-abcdef", 1, "preserve-and-close", nil)
	pointer := qualRecordFrame(binary.BigEndian.AppendUint64(nil, 1), ceb.hash)
	require.NoError(t, decoder.VerifyCurrent(ceb.body.token, pointer, ceb.raw))
	require.ErrorIs(t, decoder.VerifyCurrent([]byte("OTHER-abcdef"), pointer, ceb.raw), errCEBBody)
	require.NoError(t, decoder.VerifyCurrent(ceb.body.token, pointer, ceb.raw))

	fields, err := codec.unframe(ceb.raw, cebBodyFields)
	require.NoError(t, err)
	fields[0] = []byte("unsupported-format")
	wrongVersion := qualRecordFrame(fields...)
	for _, tc := range []struct {
		name string
		raw  []byte
	}{
		{"malformed", []byte("not a framed body")},
		{"truncated", bytes.Clone(ceb.raw[:len(ceb.raw)-1])},
		{"wrong-version", wrongVersion},
	} {
		t.Run(tc.name, func(t *testing.T) {
			good, err := decodeCEB(codec, ceb.raw)
			require.NoError(t, err)
			require.Equal(t, ceb.body.token, good.token)
			decoded, err := decodeCEB(codec, tc.raw)
			require.ErrorIs(t, err, errCEBBody)
			require.Nil(t, decoded)
			require.ErrorIs(t, decoder.VerifyCurrent(ceb.body.token, pointer, tc.raw), errCEBBody)
			refs, err := decoder.Dependencies(tc.raw)
			require.ErrorIs(t, err, errCEBBody)
			require.Nil(t, refs)
			lifecycle, err := decoder.LifecycleFields(tc.raw)
			require.ErrorIs(t, err, errCEBBody)
			require.Equal(t, lifecycleCEBFields{}, lifecycle)
			admin, err := decoder.AdminState(tc.raw)
			require.ErrorIs(t, err, errCEBBody)
			require.Equal(t, cebAdminState{}, admin)
			require.NoError(t, decoder.VerifyCurrent(ceb.body.token, pointer, ceb.raw))
		})
	}
}

// Each request uses the established replica fixture and legitimate sequential
// bodies; no inconsistent records are seeded under another identity.
func TestQualPre10SP235M04ReplicaRefusals(t *testing.T) {
	first := sp238NewCEB(t, "TOKEN-abcdef", 1, "preserve-and-close", nil)
	next := sp238NewCEB(t, "TOKEN-abcdef", 2, "preserve-and-close", nil)
	store := qualRegistrationStore(t, 0)
	gate := sp238Gate(t, store)
	first.install(t, gate, -1)
	_, err := store.Commit()
	require.NoError(t, err)
	checkState := func(t *testing.T) func() {
		t.Helper()
		root, err := store.RootHash()
		require.NoError(t, err)
		root = bytes.Clone(root)
		journal := store.JournalLen()
		return func() {
			t.Helper()
			got, err := store.RootHash()
			require.NoError(t, err)
			require.Equal(t, root, got)
			require.Equal(t, journal, store.JournalLen())
		}
	}
	read := func(c *sp238CEB) {
		t.Helper()
		check := checkState(t)
		h, dependency, err := gate.VerifyCurrentEpoch(c.body.token, c.body.epoch)
		require.NoError(t, err)
		require.Equal(t, c.hash, h)
		require.Equal(t, c.commitment(t), dependency)
		check()
	}
	read(first)
	for _, tc := range []struct {
		name  string
		token []byte
		epoch uint64
	}{
		{"wrong-epoch", first.body.token, 2},
		{"wrong-identity", []byte("OTHER-abcdef"), 1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			check := checkState(t)
			h, dependency, err := gate.VerifyCurrentEpoch(tc.token, tc.epoch)
			require.ErrorIs(t, err, errCurrentLocalDependency)
			require.Nil(t, h)
			require.Nil(t, dependency)
			check()
		})
	}
	check := checkState(t)
	hash, err := gate.installBody(first.body.token, 0, first.raw)
	require.ErrorIs(t, err, errCurrentLocalDependency)
	require.Nil(t, hash)
	check()
	check = checkState(t)
	require.ErrorIs(t, gate.installCurrent(first.body.token, 0, first.hash), errCurrentLocalDependency)
	check()
	check = checkState(t)
	require.ErrorIs(t, gate.installCurrent(first.body.token, 1, next.hash), errCurrentLocalDependency)
	check()
	check = checkState(t)
	require.ErrorIs(t, gate.installCurrent([]byte("OTHER-abcdef"), 1, first.hash), errCurrentLocalDependency)
	check()
	check = checkState(t)
	hash, err = gate.installBody(first.body.token, 1, first.raw)
	require.NoError(t, err)
	require.Equal(t, first.hash, hash)
	check()
	check = checkState(t)
	// A5452 and localDependencyGate.go:331–333: exact duplicate is
	// idempotent, not a refusal. Only conflicting or regressive updates refuse.
	require.NoError(t, gate.installCurrent(first.body.token, 1, first.hash))
	check()
	read(first)

	next.install(t, gate, -1)
	_, err = store.Commit()
	require.NoError(t, err)
	read(next)
	check = checkState(t)
	require.ErrorIs(t, gate.installCurrent(first.body.token, 1, first.hash), errCurrentLocalDependency)
	check()
	read(next)
}

// An ordinary consumer error is propagated exactly rather than becoming a
// panic or a success. The preceding read rejection does not reach the consumer.
func TestQualPre10SP235M04ReaderErrorPropagation(t *testing.T) {
	ceb := sp238SCEB(t, "preserve-and-close", qualContainmentAddress)
	n := sp238SShard(t, 0, ceb, qualLifecycleParent(ceb.body.token, sp226Hash([]byte("synthetic M04 intent")), "Active"))
	root := bytes.Clone(n.root())
	journal := n.store.JournalLen()
	check := func() {
		t.Helper()
		require.Equal(t, root, n.root())
		require.Equal(t, journal, n.store.JournalLen())
	}
	calls := 0
	require.NoError(t, n.read(ceb, sp238SOk(&calls, nil)))
	require.Equal(t, 1, calls)
	check()
	outputs := len(n.boundary.outputs)

	calls = 0
	err := n.boundary.Execute(func() (*vmcommon.VMOutput, error) {
		return n.reader.withCurrent(n.context, ceb.body.token, 2, ceb.hash, sp238SOk(&calls, nil))
	})
	require.ErrorIs(t, err, errCurrentLocalDependency)
	require.Zero(t, calls)
	require.Len(t, n.boundary.outputs, outputs)
	check()

	failure := errors.New("synthetic read consumer failure")
	err = n.read(ceb, func(view lifecycleReadView) (*vmcommon.VMOutput, error) {
		calls++
		require.Equal(t, ceb.body.token, view.token)
		require.Equal(t, ceb.hash, view.cebHash)
		return nil, failure
	})
	require.ErrorIs(t, err, failure)
	require.Equal(t, 1, calls)
	require.Len(t, n.boundary.outputs, outputs)
	check()
}
