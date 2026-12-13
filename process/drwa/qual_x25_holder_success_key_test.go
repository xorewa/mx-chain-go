package drwa

import (
	"bytes"
	"testing"

	"github.com/multiversx/mx-chain-go/testscommon/marshallerMock"
	"github.com/stretchr/testify/require"
)

func TestQualX25HolderSuccessKeyPropagatesFramingRefusal(t *testing.T) {
	store := qualContainmentStore(t)
	native := sp238SCodec(t, store)
	commitment := bytes.Repeat([]byte{0x23}, 32)
	// The commitment is full width, but the admitted codec bound cannot
	// encode that field. It must not return any protected key on refusal.
	narrow, err := newHolderRecordCodec(native, len(commitment)-1)
	require.NoError(t, err)
	key, err := narrow.holderSuccessKey(commitment)
	require.ErrorIs(t, err, ErrHolderDecisionAdmission)
	require.Nil(t, key)

	// One native Batch field takes two wire bytes in addition to the digest.
	// A field that fits its own limit can still exceed the record limit.
	bounded := *native
	bounded.maxBytes = len(commitment) + 1
	codec, err := newHolderRecordCodec(&bounded, len(commitment))
	require.NoError(t, err)
	key, err = codec.holderSuccessKey(commitment)
	require.ErrorIs(t, err, errInvalidRegistrationRecord)
	require.Nil(t, key)

	bounded.maxBytes++
	key, err = codec.holderSuccessKey(commitment)
	require.NoError(t, err)
	require.Len(t, key, holderSuccessKeyBytes)
	prefix := []byte(pendingFinalPrefix + holderSuccessAssociationKind + "@")
	require.True(t, bytes.HasPrefix(key, prefix))
	fields, err := codec.fields(key[len(prefix):], 1)
	require.NoError(t, err)
	require.Equal(t, [][]byte{commitment}, fields)
}

func TestQualX25HolderSuccessKeyRefusesNoncanonicalWireWidth(t *testing.T) {
	native := sp238SCodec(t, qualContainmentStore(t))
	commitment := bytes.Repeat([]byte{0x23}, 32)
	marshaller := native.marshaller
	calls := 0
	native.marshaller = &marshallerMock.MarshalizerStub{MarshalCalled: func(value interface{}) ([]byte, error) {
		calls++
		canonical, err := marshaller.Marshal(value)
		require.NoError(t, err)
		require.Len(t, canonical, len(commitment)+2)
		return append(canonical, 0), nil
	}}
	codec, err := newHolderRecordCodec(native, len(commitment))
	require.NoError(t, err)
	key, err := codec.holderSuccessKey(commitment)
	require.ErrorIs(t, err, errInvalidRegistrationRecord)
	require.Nil(t, key)
	require.Equal(t, 1, calls)
}
