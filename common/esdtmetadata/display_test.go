package esdtmetadata_test

import (
	"fmt"
	"reflect"
	"testing"

	"github.com/multiversx/mx-chain-core-go/data/esdt"
	"github.com/multiversx/mx-chain-core-go/marshal"
	"github.com/multiversx/mx-chain-go/common/esdtmetadata"
	"github.com/stretchr/testify/require"
)

func TestQualM8OrdinaryMetadataSourceTypes(t *testing.T) {
	// Keep every declared native and display field representation tied to the
	// actual DTO types, rather than an independently asserted field taxonomy.
	types := map[string]reflect.Type{
		"[]byte": reflect.TypeOf([]byte(nil)), "[][]byte": reflect.TypeOf([][]byte(nil)),
		"uint32": reflect.TypeOf(uint32(0)), "string": reflect.TypeOf(""),
	}
	for _, f := range esdtmetadata.Representations() {
		actual, ok := reflect.TypeOf(esdt.MetaData{}).FieldByName(string(f.Field))
		require.True(t, ok)
		require.Equal(t, actual.Type, types[f.NativeType])
		multiplicity := "opt"
		if f.Protobuf.Repeated {
			multiplicity = "rep"
		}
		require.Equal(t, fmt.Sprintf("%s,%d,%s,name=%s,proto3", f.Protobuf.Encoding, f.Protobuf.Number, multiplicity, f.Field), actual.Tag.Get("protobuf"))
		display, ok := reflect.TypeOf(esdtmetadata.Display{}).FieldByName(string(f.Field))
		require.True(t, ok)
		require.Equal(t, display.Type, types[f.DisplayType])
	}
	absent, present := esdtmetadata.ReadDisplay(nil)
	require.False(t, present)
	require.Equal(t, esdtmetadata.Display{}, absent)
	empty, present := esdtmetadata.ReadDisplay(&esdt.MetaData{})
	require.True(t, present)
	require.Equal(t, esdtmetadata.Display{Royalties: "0"}, empty)
	// Unsigned native representation, not an independently selected royalty
	// policy bound. Verify decimal display, ordered repeated byte slices and
	// no mutation of the input DTO.
	native := &esdt.MetaData{Royalties: ^uint32(0), URIs: [][]byte{[]byte("a"), []byte("b"), []byte("a")}}
	got, present := esdtmetadata.ReadDisplay(native)
	require.True(t, present)
	require.Equal(t, "4294967295", got.Royalties)
	require.Equal(t, native.URIs, got.URIs)
	require.Equal(t, ^uint32(0), native.Royalties)
}

// Exact native ordinary framing, independent of the generated marshal bytes.
// These are only inert DTO values, not selected DRWA metadata or state.
func TestQualM8OrdinaryMetadataNativeWire(t *testing.T) {
	native := &esdt.MetaData{
		Nonce: 3, Name: []byte("N"), Creator: []byte("C"), Royalties: 300,
		Hash: []byte("H"), URIs: [][]byte{[]byte("x"), []byte("y"), []byte("x")},
		Attributes: []byte("A"),
	}
	want := []byte{0x08, 0x03, 0x12, 1, 'N', 0x1a, 1, 'C', 0x20, 0xac, 0x02,
		0x2a, 1, 'H', 0x32, 1, 'x', 0x32, 1, 'y', 0x32, 1, 'x', 0x3a, 1, 'A'}
	owner := &marshal.GogoProtoMarshalizer{}
	encoded, err := owner.Marshal(native)
	require.NoError(t, err)
	require.Equal(t, want, encoded)
	var readback esdt.MetaData
	require.NoError(t, owner.Unmarshal(&readback, want))
	require.Equal(t, native, &readback)
}
