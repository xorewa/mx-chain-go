package node

import (
	"testing"

	"github.com/stretchr/testify/require"
)

// Incomplete detached display labels remain presentable without synthesizing
// a suffix. No account, lookup or token operation is performed.
func TestQualSP218Z2OrdinaryTokenDisplayFallback(t *testing.T) {
	for _, label := range []string{"label", "ITEM-ab"} {
		require.Equal(t, label, adjustNftTokenIdentifier(label, 1))
	}
}
