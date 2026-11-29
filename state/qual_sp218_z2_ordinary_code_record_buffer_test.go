package state

import (
	"testing"

	"github.com/stretchr/testify/require"
)

// A caller-owned buffer is part of the generated DTO representation contract.
// The inert label is not executable code and no storage interface is involved.
func TestQualSP218Z2OrdinaryCodeRecordCallerBuffer(t *testing.T) {
	value := &CodeEntry{Code: []byte("DTO"), NumReferences: 300}
	want := []byte{0x0a, 3, 'D', 'T', 'O', 0x10, 0xac, 0x02}
	buffer := make([]byte, len(want))
	n, err := value.MarshalTo(buffer)
	require.NoError(t, err)
	require.Equal(t, len(want), n)
	require.Equal(t, want, buffer)

	var result CodeEntry
	require.NoError(t, result.Unmarshal(buffer))
	require.Equal(t, []byte("DTO"), result.GetCode())
	require.Equal(t, uint32(300), result.GetNumReferences())
}
