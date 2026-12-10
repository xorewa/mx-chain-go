package drwa

import (
	"testing"

	"github.com/multiversx/mx-chain-core-go/marshal"
	"github.com/stretchr/testify/require"
)

type r17RegistryEncodeFault struct{ marshal.Marshalizer }

func (r17RegistryEncodeFault) Marshal(interface{}) ([]byte, error) { return nil, errSP222Fault }

func TestQualR17SP222RegistryPendingReadFaults(t *testing.T) {
	const token = "TOKEN-abcdef"
	w, b, in := r17RegistryCoverageWorld(t)
	w.beginRegistry(b)
	out, err := w.registry.DeltaFunction().ProcessBuiltinFunction(nil, nil, in)
	require.NoError(t, err)
	require.Empty(t, out.ReturnData)
	w.commitRegistry(b)
	s := w.registry.settlement
	account, err := w.registry.systemAccount()
	require.NoError(t, err)
	root := w.root()
	for at := 1; at <= 3; at++ {
		w.faults.kind, w.faults.at, w.faults.count = "read", at, 0
		got, err := s.pendingMember(account, 0)
		w.faults.kind = ""
		require.Error(t, err)
		require.Nil(t, got)
		require.Equal(t, root, w.root())
	}
	tokenBytes, err := s.pendingMember(account, 0)
	require.NoError(t, err)
	require.Equal(t, []byte(token), tokenBytes)
	encoded := w.value("pending", registryFinalKey(tokenBytes))
	codec, err := newRegistrationRecords(w.faults, w.mar, w.imp.args.Hasher, w.imp.args.MaxRecordBytes)
	require.NoError(t, err)
	records := &pendingFinalRecords{codec: codec}
	require.NoError(t, s.validateMemberRecord(records, encoded, tokenBytes, 0))
	require.ErrorIs(t, s.validateMemberRecord(records, encoded, tokenBytes, 1), ErrInvalidRegistryDelta)
	fields, err := codec.unframe(encoded, 5)
	require.NoError(t, err)
	_, _, _, err = s.decodeBody(fields[3][:len(fields[3])-1])
	require.ErrorIs(t, err, ErrInvalidRegistryDelta)
	// Simulate a lost local nonce field, not an alternative proof.
	body := append([]byte(nil), fields[3]...)
	clear(body[8:16])
	_, _, _, err = s.decodeBody(body)
	require.ErrorIs(t, err, ErrInvalidRegistryDelta)
	saved := w.imp.args.Marshaller
	w.imp.args.Marshaller = r17RegistryEncodeFault{saved}
	_, err = s.pendingMember(account, 0)
	require.ErrorIs(t, err, errSP222Fault)
	w.imp.args.Marshaller = saved
	_, err = registryRecordedCount(account, 0)
	require.ErrorIs(t, err, ErrInvalidRegistryDelta)
	// The committed count record is eight bytes. Loss of even its last byte
	// makes the projection unresolved, not empty.
	native := account.(*sp222FaultAccount).UserAccountHandler
	raw, _, err := native.RetrieveValue([]byte(registryRecordedCountKey))
	require.NoError(t, err)
	require.Len(t, raw, 8)
	require.NoError(t, native.SaveKeyValue([]byte(registryRecordedCountKey), raw[:7]))
	require.NoError(t, w.store.SaveAccount(native))
	require.ErrorIs(t, w.registry.reconstruct(w.root()), ErrInvalidRegistryDelta)
	_, err = w.registry.ClassifyToken([]byte(token))
	require.ErrorIs(t, err, ErrClassificationUnresolved)
	require.NoError(t, w.store.RevertToSnapshot(0))
	require.Equal(t, root, w.root())
	require.NoError(t, w.registry.BeginExecution())
	w.status(token, true, false)
}
