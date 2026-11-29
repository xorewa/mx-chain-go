package state

import (
	"testing"

	"github.com/stretchr/testify/require"
)

// Verify local generated-message operations on inert display data only.
// No code, account, storage interface or state is accessed or executed.
func TestQualSP218Z2OrdinaryCodeRecordMerge(t *testing.T) {
	value := &CodeEntry{Code: []byte("DTO")}
	other := &CodeEntry{NumReferences: 300}
	want := &CodeEntry{Code: []byte("DTO"), NumReferences: 300}
	value.XXX_Merge(other)
	require.True(t, want.Equal(value))
	value.XXX_DiscardUnknown()
	require.True(t, want.Equal(value))
	actual, err := value.Marshal()
	require.NoError(t, err)
	require.Equal(t, []byte{0x0a, 3, 'D', 'T', 'O', 0x10, 0xac, 2}, actual)
}

func TestQualSP218Z2OrdinaryCodeRecordCompatibleWire(t *testing.T) {
	// Valid later display-field extensions are opaque and discarded by this
	// generated version. No malformed or externally received inputs.
	base := []byte{0x0a, 3, 'D', 'T', 'O', 0x10, 0xac, 2}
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
			wire := append(append([]byte{}, base...), ext.wire...)
			var value CodeEntry
			require.NoError(t, value.Unmarshal(wire))
			require.Equal(t, []byte("DTO"), value.GetCode())
			require.Equal(t, uint32(300), value.GetNumReferences())
			got, err := value.Marshal()
			require.NoError(t, err)
			require.Equal(t, base, got)
		})
	}

	// An explicitly empty optional label is semantically empty and the
	// canonical encoder omits it.
	var empty CodeEntry
	require.NoError(t, empty.Unmarshal([]byte{0x0a, 0}))
	require.NotNil(t, empty.GetCode())
	require.Empty(t, empty.GetCode())
	wire, err := empty.Marshal()
	require.NoError(t, err)
	require.Empty(t, wire)
}
