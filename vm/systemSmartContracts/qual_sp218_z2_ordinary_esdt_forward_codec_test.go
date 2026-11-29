package systemSmartContracts

import (
	"testing"

	"github.com/stretchr/testify/require"
)

// A protobuf consumer may receive a well-formed later display-field extension.
// These short opaque fixtures use only valid standard protobuf wire types;
// they do not exercise malformed data, runtime requests or token operations.
func TestQualSP218Z2OrdinaryESDTForwardCompatibleRepresentation(t *testing.T) {
	type record interface {
		Marshal() ([]byte, error)
		Unmarshal([]byte) error
	}
	extensions := []struct {
		name string
		wire []byte
	}{
		{"integer", []byte{0xa0, 6, 0x96, 1}},
		{"fixed64", []byte{0xa9, 6, 1, 2, 3, 4, 5, 6, 7, 8}},
		{"text", []byte{0xb2, 6, 2, 'o', 'k'}},
		{"fixed32", []byte{0xbd, 6, 1, 2, 3, 4}},
	}
	metadata := []byte{0x12, 4, 'I', 'r', 'i', 's', 0x6a, 1, 0, 0x72, 1, 0}
	config := []byte{0x12, 2, 0, 75, 0x18, 3, 0x20, 20}
	label := []byte{0x12, 2, 'a', 'b'}
	for _, tc := range []struct {
		name  string
		make  func() record
		known []byte
	}{
		{"v1", func() record { return &ESDTDataV1{} }, metadata},
		{"v2", func() record { return &ESDTDataV2{} }, metadata},
		{"config", func() record { return &ESDTConfig{} }, config},
		{"label", func() record { return &ESDTRoles{} }, label},
	} {
		for _, ext := range extensions {
			t.Run(tc.name+"/"+ext.name, func(t *testing.T) {
				wire := append(append([]byte{}, tc.known...), ext.wire...)
				decoded := tc.make()
				require.NoError(t, decoded.Unmarshal(wire))
				encoded, err := decoded.Marshal()
				require.NoError(t, err)
				require.Equal(t, tc.known, encoded)
			})
		}
	}
}
