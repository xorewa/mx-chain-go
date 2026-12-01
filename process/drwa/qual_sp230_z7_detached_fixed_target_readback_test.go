package drwa

import (
	"bytes"
	"encoding/binary"
	"io"
	"testing"

	"github.com/stretchr/testify/require"
)

// Positive detached readback of the pre-existing experimental scope metadata.
// These labels are not real account facts, authority or an admitted stage.
func TestQualSP230Z7DetachedFixedTargetReadback(t *testing.T) {
	fixed := privilegedFixedTargetIdentity{
		domain: []byte("domain A"), token: []byte("token A"), program: []byte("programme A"), target: []byte("target A"),
		actionID: []byte("action A"), planDigest: []byte("plan A"),
	}
	const nonce uint64 = 2
	const epoch uint32 = 3
	fixture := PrivilegedConsentScope{Domain: []byte("domain A"), Token: []byte("token A"), Program: []byte("programme A"), Target: []byte("target A"), Roles: []byte("fixture-labels"), Address: []byte("fixture-display")}
	encoded := encodeExperimentalConsent(fixture, nonce, epoch)
	r := bytes.NewReader(encoded)
	version, err := r.ReadByte()
	require.NoError(t, err)
	require.Equal(t, byte(1), version)
	var observedNonce uint64
	var observedEpoch uint32
	require.NoError(t, binary.Read(r, binary.BigEndian, &observedNonce))
	require.NoError(t, binary.Read(r, binary.BigEndian, &observedEpoch))
	require.Equal(t, nonce, observedNonce)
	require.Equal(t, epoch, observedEpoch)
	// Each length is taken only from the known positive detached fixture;
	// this test-only reader is not a general protocol decoder.
	fields := make([][]byte, 0, 6)
	for _, expected := range [][]byte{fixture.Domain, fixture.Token, fixture.Program, fixture.Target, fixture.Roles, fixture.Address} {
		var length uint64
		require.NoError(t, binary.Read(r, binary.BigEndian, &length))
		require.Equal(t, uint64(len(expected)), length)
		value := make([]byte, len(expected))
		_, err = io.ReadFull(r, value)
		require.NoError(t, err)
		require.Equal(t, expected, value)
		fields = append(fields, value)
	}
	require.Zero(t, r.Len())
	readback := PrivilegedConsentScope{Domain: fields[0], Token: fields[1], Program: fields[2], Target: fields[3], Roles: fields[4], Address: fields[5]}
	selected := privilegedFixedTargetIdentity{domain: []byte("domain A"), token: []byte("token A"), program: []byte("programme A"), target: []byte("target A"), actionID: []byte("action A"), planDigest: []byte("plan A")}
	require.NoError(t, checkPrivilegedFixedTarget(fixed, selected, readback))
	require.Equal(t, fixture, readback)
}
