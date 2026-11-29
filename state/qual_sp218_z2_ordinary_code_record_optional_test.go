package state

import (
	"testing"

	"github.com/stretchr/testify/require"
)

// Optional display record and valid empty protobuf representation; the byte
// labels are inert data, never loaded or executed, and no state is accessed.
func TestQualSP218Z2OrdinaryCodeRecordOptional(t *testing.T) {
	var absent *CodeEntry
	empty := &CodeEntry{}
	present := &CodeEntry{Code: []byte("DTO"), NumReferences: 3}
	require.True(t, absent.Equal(nil))
	require.True(t, absent.Equal((*CodeEntry)(nil)))
	require.False(t, empty.Equal(absent))
	require.False(t, absent.Equal(empty))
	require.False(t, present.Equal(&CodeEntry{Code: []byte("other"), NumReferences: 3}))
	require.False(t, present.Equal(&CodeEntry{Code: []byte("DTO"), NumReferences: 4}))
	require.Nil(t, absent.GetCode())
	require.Zero(t, absent.GetNumReferences())
	require.Zero(t, absent.Size())
	require.Zero(t, empty.Size())
	require.Equal(t, "nil", absent.String())
	require.Equal(t, "nil", absent.GoString())
	require.Equal(t, "&state.CodeEntry{Code: []byte{0x44, 0x54, 0x4f},\nNumReferences: 0x3,\n}", present.GoString())
	wire, err := empty.Marshal()
	require.NoError(t, err)
	require.Empty(t, wire)
	var decoded CodeEntry
	require.NoError(t, decoded.Unmarshal(wire))
	require.True(t, empty.Equal(&decoded))
}
