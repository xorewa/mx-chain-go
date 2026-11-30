package counters

import (
	"testing"

	"github.com/stretchr/testify/require"
)

func TestQualSP218Z4OrdinaryDisabledCounterMetadata(t *testing.T) {
	c := NewDisabledCounter()
	require.False(t, c.IsInterfaceNil())
	require.NotNil(t, c.GetCounterValues())
	require.Empty(t, c.GetCounterValues())
}
