package systemSmartContracts

import (
	"testing"

	"github.com/stretchr/testify/require"
)

// Opaque synthetic byte labels exercise the repeated-bytes codec only. None
// is an account address or a protocol role identifier; no authorization,
// account, contract, operation or stored state is involved.
func TestQualSP218Z2OrdinaryESDTRepeatedLabelWire(t *testing.T) {
	value := &ESDTRoles{Address: []byte("dto"), Roles: [][]byte{[]byte("a"), []byte("bc")}}
	want := []byte{0x0a, 3, 'd', 't', 'o', 0x12, 1, 'a', 0x12, 2, 'b', 'c'}
	require.Equal(t, len(want), value.Size())
	require.Equal(t, len(want), value.XXX_Size())
	wire, err := value.Marshal()
	require.NoError(t, err)
	require.Equal(t, want, wire)
	buf := make([]byte, len(want))
	n, err := value.MarshalTo(buf)
	require.NoError(t, err)
	require.Equal(t, len(want), n)
	require.Equal(t, want, buf)

	var decoded ESDTRoles
	require.NoError(t, decoded.XXX_Unmarshal(buf))
	require.Equal(t, []byte("dto"), decoded.GetAddress())
	require.Equal(t, [][]byte{[]byte("a"), []byte("bc")}, decoded.GetRoles())
	require.True(t, value.Equal(&decoded))
	require.True(t, value.Equal(decoded))
	require.False(t, value.Equal(&ESDTRoles{Address: []byte("other"), Roles: value.Roles}))
	require.False(t, value.Equal(&ESDTRoles{Address: value.Address, Roles: [][]byte{[]byte("a")}}))
	require.False(t, value.Equal(&ESDTRoles{Address: value.Address, Roles: [][]byte{[]byte("a"), []byte("bd")}}))

	for _, deterministic := range []bool{false, true} {
		got, err := decoded.XXX_Marshal(make([]byte, len(want)), deterministic)
		require.NoError(t, err)
		require.Equal(t, want, got)
	}
	meta, index := decoded.Descriptor()
	require.NotEmpty(t, meta)
	require.Equal(t, []int{2}, index)
	require.Equal(t, "&ESDTRoles{Address:[100 116 111],Roles:[[97] [98 99]],}", decoded.String())
	require.Contains(t, decoded.GoString(), "Roles: [][]uint8{[]uint8{0x61}, []uint8{0x62, 0x63}}")
	var merged ESDTRoles
	merged.XXX_Merge(&decoded)
	require.True(t, value.Equal(&merged))
	merged.XXX_DiscardUnknown()
	require.True(t, value.Equal(&merged))

	var absent *ESDTRoles
	require.Zero(t, absent.Size())
	require.Nil(t, absent.GetAddress())
	require.Nil(t, absent.GetRoles())
	require.Equal(t, "nil", absent.String())
	require.Equal(t, "nil", absent.GoString())
	require.True(t, absent.Equal(nil))
	require.True(t, absent.Equal((*ESDTRoles)(nil)))
	require.False(t, value.Equal(absent))
	require.False(t, absent.Equal(value))
	decoded.Reset()
	require.Nil(t, decoded.GetAddress())
	require.Nil(t, decoded.GetRoles())
	empty, err := decoded.Marshal()
	require.NoError(t, err)
	require.Empty(t, empty)
}

// Two independent embedded opaque labels check the ordinary representation
// of repeated messages, without supplying any real account or role value.
func TestQualSP218Z2OrdinaryESDTEmbeddedLabelWire(t *testing.T) {
	items := []*ESDTRoles{{Roles: [][]byte{[]byte("a")}}, {Roles: [][]byte{[]byte("bc")}}}
	type metadata interface {
		Marshal() ([]byte, error)
		Unmarshal([]byte) error
		Size() int
		Equal(interface{}) bool
		GetSpecialRoles() []*ESDTRoles
	}
	want := []byte{0x6a, 1, 0, 0x72, 1, 0, 0x9a, 1, 3, 0x12, 1, 'a', 0x9a, 1, 4, 0x12, 2, 'b', 'c'}
	for _, tc := range []struct {
		name                             string
		input, output, different, absent metadata
	}{
		{"v1", &ESDTDataV1{SpecialRoles: items}, &ESDTDataV1{}, &ESDTDataV1{SpecialRoles: items[:1]}, (*ESDTDataV1)(nil)},
		{"v2", &ESDTDataV2{SpecialRoles: items}, &ESDTDataV2{}, &ESDTDataV2{SpecialRoles: items[:1]}, (*ESDTDataV2)(nil)},
	} {
		t.Run(tc.name, func(t *testing.T) {
			require.Equal(t, len(want), tc.input.Size())
			wire, err := tc.input.Marshal()
			require.NoError(t, err)
			require.Equal(t, want, wire)
			require.NoError(t, tc.output.Unmarshal(wire))
			require.Equal(t, items, tc.output.GetSpecialRoles())
			require.True(t, tc.input.Equal(tc.output))
			require.False(t, tc.input.Equal(tc.different))
			require.Nil(t, tc.absent.GetSpecialRoles())
			again, err := tc.output.Marshal()
			require.NoError(t, err)
			require.Equal(t, want, again)
		})
	}
}
