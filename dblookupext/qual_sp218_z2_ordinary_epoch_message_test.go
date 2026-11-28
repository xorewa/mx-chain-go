package dblookupext

import (
	"testing"

	"github.com/stretchr/testify/require"
)

// The generated epoch message interface represents an ordinary reporting scalar.
// It is independent of lookup, state, and block processing.
func TestQualSP218Z2OrdinaryEpochMessageInterface(t *testing.T) {
	var value EpochByHash
	wire := []byte{0x08, 0xac, 0x02}
	descriptor, index := value.Descriptor()
	require.NotEmpty(t, descriptor)
	require.Equal(t, []int{0}, index)
	require.NoError(t, value.XXX_Unmarshal(wire))
	require.Equal(t, uint32(300), value.GetEpoch())
	require.Equal(t, len(wire), value.XXX_Size())
	for _, deterministic := range []bool{false, true} {
		got, err := value.XXX_Marshal(make([]byte, len(wire)), deterministic)
		require.NoError(t, err)
		require.Equal(t, wire, got)
	}
	value.Reset()
	require.Equal(t, uint32(0), value.GetEpoch())
}
