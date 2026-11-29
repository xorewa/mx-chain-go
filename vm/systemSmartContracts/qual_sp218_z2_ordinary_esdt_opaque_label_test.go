package systemSmartContracts

import (
	"testing"

	"github.com/stretchr/testify/require"
)

// The optional opaque byte-field representation is tested using a short
// text label, not an account identifier. No record is installed or evaluated.
func TestQualSP218Z2OrdinaryESDTOpaqueRecordLabel(t *testing.T) {
	type record interface {
		Marshal() ([]byte, error)
		Unmarshal([]byte) error
		Size() int
		Equal(interface{}) bool
		GetOwnerAddress() []byte
	}
	metadataWire := []byte{0x0a, 3, 'd', 't', 'o', 0x6a, 1, 0, 0x72, 1, 0}
	configWire := []byte{0x0a, 3, 'd', 't', 'o', 0x12, 1, 0}
	for _, tc := range []struct {
		name                          string
		input, decoded, other, absent record
		wire                          []byte
	}{
		{"v1", &ESDTDataV1{OwnerAddress: []byte("dto")}, &ESDTDataV1{}, &ESDTDataV1{OwnerAddress: []byte("other")}, (*ESDTDataV1)(nil), metadataWire},
		{"v2", &ESDTDataV2{OwnerAddress: []byte("dto")}, &ESDTDataV2{}, &ESDTDataV2{OwnerAddress: []byte("other")}, (*ESDTDataV2)(nil), metadataWire},
		{"config", &ESDTConfig{OwnerAddress: []byte("dto")}, &ESDTConfig{}, &ESDTConfig{OwnerAddress: []byte("other")}, (*ESDTConfig)(nil), configWire},
	} {
		t.Run(tc.name, func(t *testing.T) {
			require.Equal(t, len(tc.wire), tc.input.Size())
			wire, err := tc.input.Marshal()
			require.NoError(t, err)
			require.Equal(t, tc.wire, wire)
			require.NoError(t, tc.decoded.Unmarshal(wire))
			require.Equal(t, []byte("dto"), tc.decoded.GetOwnerAddress())
			require.True(t, tc.input.Equal(tc.decoded))
			require.False(t, tc.input.Equal(tc.other))
			require.Nil(t, tc.absent.GetOwnerAddress())
			encodedAgain, err := tc.decoded.Marshal()
			require.NoError(t, err)
			require.Equal(t, tc.wire, encodedAgain)
		})
	}
}

func TestQualSP218Z2OrdinaryESDTEmbeddedLabelDisplay(t *testing.T) {
	type view interface {
		Equal(interface{}) bool
		String() string
		GoString() string
	}
	first := []*ESDTRoles{{Roles: [][]byte{[]byte("a")}}}
	second := []*ESDTRoles{{Roles: [][]byte{[]byte("b")}}}
	for _, pair := range []struct {
		name string
		a, b view
	}{
		{"v1", &ESDTDataV1{SpecialRoles: first}, &ESDTDataV1{SpecialRoles: second}},
		{"v2", &ESDTDataV2{SpecialRoles: first}, &ESDTDataV2{SpecialRoles: second}},
	} {
		t.Run(pair.name, func(t *testing.T) {
			require.False(t, pair.a.Equal(pair.b))
			require.False(t, pair.b.Equal(pair.a))
			require.False(t, pair.a.Equal("not a record"))
			require.Contains(t, pair.a.String(), "Roles:[[97]]")
			require.Contains(t, pair.a.GoString(), "Roles: [][]uint8{[]uint8{0x61}}")
		})
	}
}
