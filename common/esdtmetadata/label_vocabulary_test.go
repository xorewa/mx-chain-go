package esdtmetadata_test

import (
	"testing"

	"github.com/multiversx/mx-chain-core-go/data/esdt"
	"github.com/multiversx/mx-chain-core-go/marshal"
	"github.com/multiversx/mx-chain-go/common/esdtmetadata"
	"github.com/stretchr/testify/require"
)

func TestQualM8OrdinaryPublicLabelCodec(t *testing.T) {
	// Detached ordinary byte vectors only, not actual token/programme names.
	entries := []esdtmetadata.NativeLabelEntry{
		{ID: "B", Value: []byte("Example-B")},
		{ID: "A", Value: []byte("Example A ")},
	}
	vocabulary, ok := esdtmetadata.CompileNativeLabelVocabulary(entries)
	require.True(t, ok)
	require.Equal(t, []string{"A", "B"}, vocabulary.IDs())
	require.Equal(t, uint64(10), vocabulary.MaximumValueBytes())
	require.Equal(t, "B", entries[0].ID)
	entries[1].Value[0] = 'z'
	ids := vocabulary.IDs()
	ids[0] = "caller-only"
	require.Equal(t, []string{"A", "B"}, vocabulary.IDs())
	name, ok := vocabulary.Encode("A")
	require.True(t, ok)
	require.Equal(t, []byte("Example A "), name)
	id, ok := vocabulary.Decode(name)
	require.True(t, ok)
	require.Equal(t, "A", id)

	// The existing native metadata marshaller retains exact selected Name
	// bytes and the measured maximum includes tag/length, not display bytes.
	native := &esdt.MetaData{Name: name}
	raw, err := (&marshal.GogoProtoMarshalizer{}).Marshal(native)
	require.NoError(t, err)
	require.Equal(t, append([]byte{0x12, 10}, []byte("Example A ")...), raw)
	wire, ok := esdtmetadata.MeasureNativeMetadataWireBounds(esdtmetadata.NativeMetadataWireBounds{NameBytes: vocabulary.MaximumValueBytes()})
	require.True(t, ok)
	require.Equal(t, uint64(12), wire.Name)
	require.Equal(t, uint64(native.Size()), wire.Total)
	name[0] = 'z'
	again, ok := vocabulary.Encode("A")
	require.True(t, ok)
	require.Equal(t, []byte("Example A "), again)
	second, ok := vocabulary.Encode("B")
	require.True(t, ok)
	require.Equal(t, []byte("Example-B"), second)
	id, ok = vocabulary.Decode(second)
	require.True(t, ok)
	require.Equal(t, "B", id)

	_, ok = vocabulary.Encode("unselected")
	require.False(t, ok)
	_, ok = vocabulary.Decode([]byte("Example A"))
	require.False(t, ok) // no whitespace normalization
}

func TestQualM8OrdinaryPublicLabelCodecAmbiguity(t *testing.T) {
	// An ordinary data mapping must identify each exact byte value once.
	// These are mapping-construction semantics, not runtime admission tests.
	for _, labels := range [][]esdtmetadata.NativeLabelEntry{
		nil,
		{{ID: "", Value: []byte("a")}},
		{{ID: "A"}},
		{{ID: "A", Value: []byte("a")}, {ID: "B", Value: []byte("a")}},
		{{ID: "A", Value: []byte("a")}, {ID: "A", Value: []byte("b")}},
	} {
		vocabulary, ok := esdtmetadata.CompileNativeLabelVocabulary(labels)
		require.False(t, ok)
		require.Empty(t, vocabulary.IDs())
		require.Zero(t, vocabulary.MaximumValueBytes())
	}
}

func TestQualM8OrdinaryPublicLabelInclusion(t *testing.T) {
	compile := func(entries ...esdtmetadata.NativeLabelEntry) esdtmetadata.NativeLabelVocabulary {
		v, ok := esdtmetadata.CompileNativeLabelVocabulary(entries)
		require.True(t, ok)
		return v
	}
	a := esdtmetadata.NativeLabelEntry{ID: "A", Value: []byte("a")}
	b := esdtmetadata.NativeLabelEntry{ID: "B", Value: []byte("b")}
	source := compile(a)
	target := compile(b, a)
	require.True(t, target.Includes(source))
	require.True(t, source.Includes(source))
	require.False(t, source.Includes(target))
	require.False(t, compile(b).Includes(source))
	remapped := compile(esdtmetadata.NativeLabelEntry{ID: "A", Value: []byte("b")}, esdtmetadata.NativeLabelEntry{ID: "B", Value: []byte("a")})
	require.False(t, remapped.Includes(source))
	require.False(t, target.Includes(esdtmetadata.NativeLabelVocabulary{}))
}
