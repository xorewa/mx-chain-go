package state

import (
	"testing"

	"github.com/stretchr/testify/require"
)

// A detached record and a bare display scalar are distinct message values.
func TestQualSP218Z2OrdinaryCodeRecordTypeComparison(t *testing.T) {
	value := &CodeEntry{Code: []byte("DTO"), NumReferences: 3}
	require.True(t, value.Equal(CodeEntry{Code: []byte("DTO"), NumReferences: 3}))
	require.False(t, value.Equal(uint32(3)))
}
