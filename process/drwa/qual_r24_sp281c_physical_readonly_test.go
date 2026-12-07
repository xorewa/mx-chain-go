package drwa

import (
	"bytes"
	"testing"

	"github.com/multiversx/mx-chain-core-go/hashing/blake2b"
	"github.com/multiversx/mx-chain-core-go/marshal"
	"github.com/stretchr/testify/require"
)

func TestQualR24SP281CDetachedCodecRefusesIncompleteRecords(t *testing.T) {
	hasher := blake2b.NewBlake2b()
	c := &registrationRecords{hasher: hasher, marshaller: &marshal.GogoProtoMarshalizer{}, maxBytes: 4096}
	digest := hasher.Compute("ordinary detached string")
	key, err := directFTSourceRecordKey(c, digest)
	require.NoError(t, err)
	require.NotEmpty(t, key)
	again, err := directFTSourceRecordKey(c, bytes.Clone(digest))
	require.NoError(t, err)
	require.Equal(t, key, again)
	key[0] ^= 1
	other, err := directFTSourceRecordKey(c, digest)
	require.NoError(t, err)
	require.Equal(t, again, other)
	for _, h := range [][]byte{nil, {1}} {
		k, e := directFTSourceRecordKey(c, h)
		require.ErrorIs(t, e, errDirectHolderRoute)
		require.Nil(t, k)
	}
	small := *c
	small.maxBytes = 1
	k, err := directFTSourceRecordKey(&small, digest)
	require.Error(t, err)
	require.Nil(t, k)
	limits := directFTRecordLimits{recordBytes: 4096, amountBytes: 32}
	require.False(t, directFTSourceShape(c, digest, nil, limits))
	raw, identity, err := encodeDirectFTSourceRecord(c, digest, nil, limits)
	require.ErrorIs(t, err, errDirectHolderRoute)
	require.Nil(t, raw)
	require.Empty(t, identity.class)
	record, err := decodeDirectFTSourceRecord(c, digest, []byte("ordinary malformed data"), limits)
	require.ErrorIs(t, err, errDirectHolderRoute)
	require.Nil(t, record)
}

func TestQualR24SP281CPhysicalBooleanEncoding(t *testing.T) {
	require.Equal(t, []byte{0}, directFTFlag(false))
	require.Equal(t, []byte{1}, directFTFlag(true))
	a := directFTFlag(true)
	a[0] = 0
	require.Equal(t, []byte{1}, directFTFlag(true))
}
