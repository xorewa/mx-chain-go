package drwa

import (
	"bytes"
	"encoding/binary"
	"testing"

	"github.com/multiversx/mx-chain-core-go/core"
	"github.com/multiversx/mx-chain-core-go/hashing/blake2b"
	"github.com/multiversx/mx-chain-core-go/marshal"
	"github.com/stretchr/testify/require"
)

// This fixture is synthetic CEB data on the installed native local-dependency
// gate. It proves a current read of its two fields, not authenticated D1/D2
// preimages, all-shard effectivity or first-supply admission.
func TestQualX60R47OP08CurrentC01DigestFields(t *testing.T) {
	codec := sp238CEBCodec(t)
	policy, err := encodeC01PolicyFields(codec)
	require.NoError(t, err)
	ceb := sp238NewCEB(t, sp238SToken, 1, "preserve-and-close", func(body *cebBody) {
		body.tokenType = uint32(core.Fungible)
		body.transferMode, body.capabilityMatrix, body.eligibilityPolicy = policy.transferMode, policy.capabilityMatrix, policy.eligibilityPolicy
	})
	store := qualRegistrationStore(t, 0)
	gate := sp238Gate(t, store)
	ceb.install(t, gate, -1)
	_, err = store.Commit()
	require.NoError(t, err)
	before, journal := qualSP224State(t, store)
	d1, d2, err := gate.CurrentC01DigestFields(ceb.body.token, ceb.body.epoch, ceb.hash)
	require.NoError(t, err)
	require.Equal(t, ceb.body.expectedTokenAdminStateHash, d1)
	require.Equal(t, ceb.body.terminalSemanticsHash, d2)
	d1[0] ^= 1
	d2[0] ^= 1
	d1, d2, err = gate.CurrentC01DigestFields(ceb.body.token, ceb.body.epoch, ceb.hash)
	require.NoError(t, err)
	require.Equal(t, ceb.body.expectedTokenAdminStateHash, d1, "caller mutation cannot alter native D1")
	require.Equal(t, ceb.body.terminalSemanticsHash, d2, "caller mutation cannot alter native D2")
	for name, input := range map[string]struct {
		token []byte
		epoch uint64
		hash  []byte
	}{
		"missing selected CEB hash": {ceb.body.token, 1, nil},
		"another selected CEB hash": {ceb.body.token, 1, bytes.Repeat([]byte{9}, len(ceb.hash))},
		"another epoch":             {ceb.body.token, 2, ceb.hash},
		"another token":             {[]byte("OTHER-abcdef"), 1, ceb.hash},
	} {
		t.Run(name, func(t *testing.T) {
			gotD1, gotD2, readErr := gate.CurrentC01DigestFields(input.token, input.epoch, input.hash)
			require.ErrorIs(t, readErr, errCurrentLocalDependency)
			require.Nil(t, gotD1)
			require.Nil(t, gotD2)
		})
	}
	gotD1, gotD2, err := (*LocalDependencyGate)(nil).CurrentC01DigestFields(ceb.body.token, 1, ceb.hash)
	require.ErrorIs(t, err, errCurrentLocalDependency)
	require.Nil(t, gotD1)
	require.Nil(t, gotD2)
	gotD1, gotD2, err = (&LocalDependencyGate{}).CurrentC01DigestFields(ceb.body.token, 1, ceb.hash)
	require.ErrorIs(t, err, errCurrentLocalDependency)
	require.Nil(t, gotD1)
	require.Nil(t, gotD2)
	after, afterJournal := qualSP224State(t, store)
	require.Equal(t, before, after)
	require.Equal(t, journal, afterJournal)

	// A corrupted native current body missing either digest must refuse, even
	// when its pointer is changed to the hash of those malformed bytes.
	for _, field := range []int{18, 22} {
		t.Run(map[int]string{18: "missing D1", 22: "missing D2"}[field], func(t *testing.T) {
			broken := qualRegistrationStore(t, 0)
			guard := sp238Gate(t, broken)
			ceb.install(t, guard, -1)
			fields, decodeErr := guard.codec.unframe(ceb.raw, cebBodyFields)
			require.NoError(t, decodeErr)
			fields[field] = nil
			raw := qualRecordFrame(fields...)
			badHash := guard.codec.hasher.Compute(string(raw))
			epoch := binary.BigEndian.AppendUint64(nil, ceb.body.epoch)
			bodyID, frameErr := guard.codec.frame(ceb.body.token, epoch)
			require.NoError(t, frameErr)
			tokenID, frameErr := guard.codec.frame(ceb.body.token)
			require.NoError(t, frameErr)
			qualRecordPut(t, broken, append([]byte(currentLocalBodyPrefix), bodyID...), raw)
			qualRecordPut(t, broken, append([]byte(currentLocalPointerPrefix), tokenID...), qualRecordFrame(epoch, badHash))
			root, count := qualSP224State(t, broken)
			missingD1, missingD2, readErr := guard.CurrentC01DigestFields(ceb.body.token, ceb.body.epoch, badHash)
			require.ErrorIs(t, readErr, errCurrentLocalDependency)
			require.Nil(t, missingD1)
			require.Nil(t, missingD2)
			unchanged, unchangedCount := qualSP224State(t, broken)
			require.Equal(t, root, unchanged)
			require.Equal(t, count, unchangedCount)
		})
	}

	// SetDecoder is a production constructor seam. Its contract permits a
	// decoder other than the factory's CEB decoder, so the C01 field reader
	// independently checks body identity even if that decoder is permissive.
	t.Run("permissive decoder cannot launder another token", func(t *testing.T) {
		wrong := sp238NewCEB(t, "OTHER-abcdef", 1, "preserve-and-close", nil)
		store := qualRegistrationStore(t, 0)
		gate, newErr := NewLocalDependencyGate(ArgsLocalDependencyGate{Accounts: store,
			Marshaller: &marshal.GogoProtoMarshalizer{}, Hasher: blake2b.NewBlake2b(), RecordBytes: 4096})
		require.NoError(t, newErr)
		require.NoError(t, gate.SetDecoder(&sp226Decoder{known: map[string][]LocalDependencyReference{
			string(wrong.raw): wrong.references,
		}}))
		materials := make(map[string][]byte, len(wrong.references))
		for i, ref := range wrong.references {
			materials[string(ref.Kind)] = wrong.materials[i]
		}
		sp226Put(t, store, sp238SToken, 1, wrong.raw, materials, wrong.references)
		root, journal := qualSP224State(t, store)
		gotD1, gotD2, readErr := gate.CurrentC01DigestFields([]byte(sp238SToken), 1, wrong.hash)
		require.ErrorIs(t, readErr, errCurrentLocalDependency)
		require.Nil(t, gotD1)
		require.Nil(t, gotD2)
		unchanged, unchangedJournal := qualSP224State(t, store)
		require.Equal(t, root, unchanged)
		require.Equal(t, journal, unchangedJournal)
	})
}
