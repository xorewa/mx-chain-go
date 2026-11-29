package processing

import (
	"testing"

	"github.com/stretchr/testify/require"
)

// An unpopulated ordinary report holder has no optional references to return.
// No component is constructed, invoked, started, or closed.
func TestQualSP218Z2OrdinaryOptionalReportHolders(t *testing.T) {
	holder := &managedProcessComponents{}

	require.Nil(t, holder.TxLogsProcessor())
	require.Nil(t, holder.HistoryRepository())
}
