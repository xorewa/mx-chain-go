package accounts

import (
	"testing"

	"github.com/stretchr/testify/require"
)

// Generated message wrappers on detached report scalar/label data only.
func TestQualSP218Z2OrdinaryUserRecordMessageWrappers(t *testing.T) {
	value := &UserAccountData{Nonce: 7}
	other := &UserAccountData{UserName: []byte("u")}
	value.XXX_Merge(other)
	want := []byte{0x08, 7, 0x12, 1, 0, 0x32, 1, 0, 0x42, 1, 'u'}
	require.Equal(t, len(want), value.XXX_Size())
	for _, deterministic := range []bool{false, true} {
		got, err := value.XXX_Marshal(make([]byte, len(want)), deterministic)
		require.NoError(t, err)
		require.Equal(t, want, got)
	}
	var decoded UserAccountData
	require.NoError(t, decoded.XXX_Unmarshal(want))
	decoded.XXX_DiscardUnknown()
	require.True(t, value.Equal(&decoded))
	decoded.Reset()
	got, err := decoded.Marshal()
	require.NoError(t, err)
	require.Equal(t, []byte{0x12, 1, 0, 0x32, 1, 0}, got)
}

func TestQualSP218Z2OrdinaryUserRecordForwardWire(t *testing.T) {
	// Valid future display extensions are ordinary opaque data, not a
	// request, stored account, malformed input or runtime action.
	base := []byte{0x08, 7, 0x12, 1, 0, 0x32, 1, 0, 0x42, 1, 'u'}
	for _, ext := range []struct {
		name string
		wire []byte
	}{
		{"integer", []byte{0xa0, 6, 0x96, 1}},
		{"fixed64", []byte{0xa9, 6, 1, 2, 3, 4, 5, 6, 7, 8}},
		{"text", []byte{0xb2, 6, 2, 'o', 'k'}},
		{"fixed32", []byte{0xbd, 6, 1, 2, 3, 4}},
	} {
		t.Run(ext.name, func(t *testing.T) {
			var decoded UserAccountData
			wire := append(append([]byte{}, base...), ext.wire...)
			require.NoError(t, decoded.Unmarshal(wire))
			require.Equal(t, uint64(7), decoded.GetNonce())
			require.Equal(t, []byte("u"), decoded.GetUserName())
			raw, err := decoded.Marshal()
			require.NoError(t, err)
			require.Equal(t, base, raw)
		})
	}
}
