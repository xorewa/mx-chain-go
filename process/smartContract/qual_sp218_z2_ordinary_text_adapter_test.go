package smartContract

import (
	"testing"

	"github.com/stretchr/testify/require"
)

// A detached text adapter must preserve the label and decode its local byte
// representation. These are display fixture strings, never contract invocations.
func TestQualSP218Z2OrdinaryTextAdapter(t *testing.T) {
	adapter := NewArgumentParser()
	require.NotNil(t, adapter)
	require.False(t, adapter.IsInterfaceNil())

	label, values, err := adapter.ParseCallData("sample@4142@43")
	require.NoError(t, err)
	require.Equal(t, "sample", label)
	require.Equal(t, [][]byte{[]byte("AB"), []byte("C")}, values)

	values, err = adapter.ParseArguments("label@4142@43")
	require.NoError(t, err)
	require.Equal(t, [][]byte{[]byte("label"), []byte("AB"), []byte("C")}, values)
}
