package state

import (
	"testing"

	"github.com/stretchr/testify/require"
)

// Only the shared generated record format, with inert label bytes rather than
// executable code. Neither a state object nor a storage interface is used.
func TestQualSP218Z2OrdinaryCodeRecordMessage(t *testing.T) {
	wire := []byte{0x0a, 0x03, 'D', 'T', 'O', 0x10, 0xac, 0x02}
	var decoded CodeEntry
	require.NoError(t, decoded.XXX_Unmarshal(wire))
	require.Equal(t, []byte("DTO"), decoded.GetCode())
	require.Equal(t, uint32(300), decoded.GetNumReferences())
	require.Equal(t, len(wire), decoded.XXX_Size())
	require.Equal(t, "&CodeEntry{Code:[68 84 79],NumReferences:300,}", decoded.String())
	independent := CodeEntry{Code: []byte("DTO"), NumReferences: 300}
	require.True(t, decoded.Equal(independent))
	require.True(t, decoded.Equal(&independent))
	encoded, err := decoded.Marshal()
	require.NoError(t, err)
	require.Equal(t, wire, encoded)
	encoded, err = decoded.XXX_Marshal(make([]byte, len(wire)), true)
	require.NoError(t, err)
	require.Equal(t, wire, encoded)
	meta, index := decoded.Descriptor()
	require.NotEmpty(t, meta)
	require.Equal(t, []int{0}, index)
	decoded.Reset()
	require.Empty(t, decoded.GetCode())
	require.Zero(t, decoded.GetNumReferences())
}
