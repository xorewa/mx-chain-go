package drwa

import (
	"bytes"
	"encoding/binary"
	"testing"

	"github.com/multiversx/mx-chain-go/state"
	"github.com/stretchr/testify/require"
)

// Store detached recovery record specimens as ordinary account data, not as
// recovery heads. The independent wire framing is the expected encoding;
// the decoder and readback must not confer authority or currentness.
func TestQualRev17SP255OrdinaryRecoveryRecordReadback(t *testing.T) {
	store, codec := qualRemainingCodec(t)
	account, err := store.GetExistingAccount(qualContainmentAddress)
	require.NoError(t, err)
	user := account.(state.UserAccountHandler)
	type specimen struct {
		token, key, source, raw []byte
	}
	cases := []specimen{
		{token: []byte("ORDINARY-abcdef"), key: []byte("fixture/ordinary/recovery-document/one")},
		{token: []byte("ARTWORK-abcdef"), key: []byte("fixture/ordinary/recovery-document/two")},
	}
	for i := range cases {
		tc := &cases[i]
		tc.source = codec.hasher.Compute("detached ordinary fixture " + string(tc.token))
		tc.raw = qualRecordFrame(tc.token, nil, nil, nil, tc.source, nil, nil, nil, nil,
			binary.BigEndian.AppendUint64(nil, 1), make([]byte, 8), []byte("SETUP"), []byte("IDLE"))
		head := recoveryHead{token: tc.token, sourceHash: tc.source, sourceEpoch: 1, sourceLRC: "SETUP", phase: "IDLE"}
		encoded, err := head.encode(codec)
		require.NoError(t, err)
		require.Equal(t, tc.raw, encoded)
		require.NoError(t, user.SaveKeyValue(tc.key, tc.raw))
	}
	require.NoError(t, store.SaveAccount(user))
	store = qualSP224Reopen(t, store)
	codec = sp238SCodec(t, store)
	root, journal := qualSP224State(t, store)
	account, err = store.GetExistingAccount(qualContainmentAddress)
	require.NoError(t, err)
	user = account.(state.UserAccountHandler)
	// The existing native read method uses only the codec; no current
	// dependency host, authority, phase transition or writer is installed.
	local := &currentLocalDependencies{codec: codec}
	for _, tc := range cases {
		t.Run(string(tc.token), func(t *testing.T) {
			raw, _, err := user.RetrieveValue(tc.key)
			require.NoError(t, err)
			require.Equal(t, tc.raw, raw)
			got, err := decodeRecoveryHead(codec, tc.token, raw)
			require.NoError(t, err)
			require.Equal(t, tc.token, got.token)
			require.Equal(t, "SETUP", got.sourceLRC)
			require.Equal(t, "IDLE", got.phase)
			require.Zero(t, got.targetEpoch)
			require.Empty(t, got.action)
			require.Empty(t, got.receipt)
			epoch, hash := got.current()
			require.EqualValues(t, 1, epoch)
			require.Equal(t, tc.source, hash)
			require.True(t, got.inactive())
			reencoded, err := got.encode(codec)
			require.NoError(t, err)
			require.Equal(t, tc.raw, reencoded)

			// A detached document is never a native recovery head or an
			// attestation. The authoritative storage remains absent.
			_, headRaw, err := readRecoveryHead(codec, local, tc.token)
			require.Error(t, err)
			require.Empty(t, headRaw)
			require.Error(t, verifyInactiveRecoveryAt(codec, local, []state.AccountsAdapter{store},
				tc.token, 1, tc.source))
			receipt, err := readRecoveryTerminalAttestationAt(codec, local, []state.AccountsAdapter{store},
				tc.token, 1, tc.source)
			require.Error(t, err)
			require.Nil(t, receipt)
		})
	}
	after, afterJournal := qualSP224State(t, store)
	require.Equal(t, root, after)
	require.Equal(t, journal, afterJournal)
}

// This is a detached value accessor check, not a phase transition or a
// claim that any encoded phase is admissible or has occurred in native state.
func TestQualRev17SP255RecoveryPhaseValueReadback(t *testing.T) {
	source, target := []byte("source document"), []byte("target document")
	for _, tc := range []struct {
		phase            string
		target, inactive bool
	}{
		{"IDLE", false, true},
		{"FENCED", false, false}, {"CLOSED", false, false},
		{"DRAINED", false, false}, {"PREPARED", false, false},
		{"READY", false, false}, {"CURRENT", true, false},
		{"CONVERGED", true, false}, {"CLEARING", true, false},
		{"EXECUTED", true, true}, {"ATTESTED", true, true},
	} {
		t.Run(tc.phase, func(t *testing.T) {
			head := recoveryHead{sourceEpoch: 1, targetEpoch: 2,
				sourceHash: bytes.Clone(source), targetHash: bytes.Clone(target), phase: tc.phase}
			epoch, hash := head.current()
			if tc.target {
				require.EqualValues(t, 2, epoch)
				require.Equal(t, target, hash)
			} else {
				require.EqualValues(t, 1, epoch)
				require.Equal(t, source, hash)
			}
			require.Equal(t, tc.inactive, head.inactive())
		})
	}
}
