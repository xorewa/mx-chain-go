package drwa

import (
	"bytes"
	"testing"

	"github.com/stretchr/testify/require"
)

// A retained readiness item is not enough when its committed CEB hash no
// longer matches the locally verified current CEB. Readiness must stay a read.
func TestX64Round46SetupReadinessRefusesRetainedWrongCurrentHash(t *testing.T) {
	_, ceb, shards := sp238SShards(t, "burn-and-retire")
	n := shards[0]
	setup := n.withSetup()
	token := []byte(sp238SToken)
	_, err := setup.Function().ProcessBuiltinFunction(nil, nil,
		sp238SCall(n.shard, sp238SToken, 1, "SETUP_READY_ACK", sp238SReady(t, ceb)))
	require.NoError(t, err)
	require.NoError(t, setup.VerifySetupReadiness(token, 1))
	key := sp238SOuterKeyPlain(setupInitializedPrefix, sp238SToken)
	original := n.value(key)
	fields, err := setup.codec.unframe(original, 4)
	require.NoError(t, err)
	fields[1] = bytes.Repeat([]byte{0x47}, setup.codec.hasher.Size())
	changed, err := setup.codec.frame(fields...)
	require.NoError(t, err)
	n.put(key, changed)
	root, journal := n.root(), n.store.JournalLen()
	require.ErrorIs(t, setup.VerifySetupReadiness(token, 1), ErrSetupShard)
	require.Equal(t, root, n.root())
	require.Equal(t, journal, n.store.JournalLen())
	n.put(key, original)
	require.NoError(t, setup.VerifySetupReadiness(token, 1))
	// Keep the CEB binding exact but change the committed genesis record hash.
	// A readiness acknowledgement cannot bless a different initialized supply.
	fields, err = setup.codec.unframe(original, 4)
	require.NoError(t, err)
	fields[2] = bytes.Repeat([]byte{0x29}, setup.codec.hasher.Size())
	changed, err = setup.codec.frame(fields...)
	require.NoError(t, err)
	n.put(key, changed)
	root, journal = n.root(), n.store.JournalLen()
	require.ErrorIs(t, setup.VerifySetupReadiness(token, 1), ErrSetupShard)
	require.Equal(t, root, n.root())
	require.Equal(t, journal, n.store.JournalLen())
	n.put(key, original)
	require.NoError(t, setup.VerifySetupReadiness(token, 1))
	// The token still fits a tightened record cap, but its framed key does not.
	capBefore := setup.codec.maxBytes
	setup.codec.maxBytes = len(token)
	root, journal = n.root(), n.store.JournalLen()
	require.Error(t, setup.VerifySetupReadiness(token, 1))
	require.Equal(t, root, n.root())
	require.Equal(t, journal, n.store.JournalLen())
	setup.codec.maxBytes = capBefore
	require.NoError(t, setup.VerifySetupReadiness(token, 1))
	var nilSetup *SetupShard
	require.ErrorIs(t, nilSetup.VerifySetupReadiness(token, 1), ErrSetupShard)
}
