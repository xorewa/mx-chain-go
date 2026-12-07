package esdtmetadata_test

import (
	"encoding/binary"
	"testing"

	"github.com/multiversx/mx-chain-core-go/data/esdt"
	"github.com/multiversx/mx-chain-core-go/marshal"
	"github.com/multiversx/mx-chain-go/common/esdtmetadata"
	"github.com/stretchr/testify/require"
)

func TestQualM8OrdinaryPublicationReferenceCodec(t *testing.T) {
	// Detached byte vectors only. No reference is fetched or resolved.
	one := esdtmetadata.PublicationReferenceID{ID: "DOC", Version: 1}
	two := esdtmetadata.PublicationReferenceID{ID: "DOC", Version: 2}
	entries := []esdtmetadata.PublicationReferenceEntry{
		{Reference: two, NativeURI: []byte("https://example.invalid/document/version-two")},
		{Reference: one, NativeURI: []byte("https://example.invalid/doc/v1")},
	}
	v, ok := esdtmetadata.CompilePublicationReferenceVocabulary(entries)
	require.True(t, ok)
	want := [][]byte{[]byte("https://example.invalid/doc/v1"), []byte("https://example.invalid/document/version-two"), []byte("https://example.invalid/doc/v1")}
	entries[1].NativeURI[0] = 'z'
	got, ok := v.EncodeOrdered([]esdtmetadata.PublicationReferenceID{one, two, one})
	require.True(t, ok)
	require.Equal(t, want, got.URIs)
	require.Equal(t, uint64(len(want[1])), got.MaximumValueBytes)
	// Independent repeated native field 6 protobuf wire oracle.
	var expected []byte
	for _, value := range want {
		expected = append(expected, 0x32)
		expected = binary.AppendUvarint(expected, uint64(len(value)))
		expected = append(expected, value...)
	}
	metadata := &esdt.MetaData{URIs: got.URIs}
	raw, err := (&marshal.GogoProtoMarshalizer{}).Marshal(metadata)
	require.NoError(t, err)
	require.Equal(t, expected, raw)
	require.Equal(t, uint64(len(expected)), got.SelectedNativeFieldBytes)
	var roundtrip esdt.MetaData
	require.NoError(t, (&marshal.GogoProtoMarshalizer{}).Unmarshal(&roundtrip, raw))
	require.Equal(t, want, roundtrip.URIs)
	got.URIs[0][0] = 'z'
	require.Equal(t, want[2], got.URIs[2])
	again, ok := v.EncodeOrdered([]esdtmetadata.PublicationReferenceID{one})
	require.True(t, ok)
	require.Equal(t, want[:1], again.URIs)
	empty, ok := v.EncodeOrdered(nil)
	require.True(t, ok)
	require.Empty(t, empty.URIs)
	require.Zero(t, empty.SelectedNativeFieldBytes)
	missing, ok := v.EncodeOrdered([]esdtmetadata.PublicationReferenceID{one, {ID: "DOC", Version: 3}})
	require.False(t, ok)
	require.Equal(t, esdtmetadata.PublicationReferenceMaterial{}, missing)
}

func TestQualM8OrdinaryPublicationReferenceMapping(t *testing.T) {
	ref := esdtmetadata.PublicationReferenceID{ID: "DOC", Version: 1}
	for _, entries := range [][]esdtmetadata.PublicationReferenceEntry{
		nil,
		{{NativeURI: []byte("candidate")}},
		{{Reference: ref}},
		{{Reference: ref, NativeURI: []byte("one")}, {Reference: ref, NativeURI: []byte("two")}},
	} {
		v, ok := esdtmetadata.CompilePublicationReferenceVocabulary(entries)
		require.False(t, ok)
		material, ok := v.EncodeOrdered(nil)
		require.False(t, ok)
		require.Equal(t, esdtmetadata.PublicationReferenceMaterial{}, material)
	}
}
