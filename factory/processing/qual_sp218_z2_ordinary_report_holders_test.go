package processing

import (
	"testing"

	factoryMock "github.com/multiversx/mx-chain-go/factory/mock"
	historyMock "github.com/multiversx/mx-chain-go/testscommon/dblookupext"
	"github.com/stretchr/testify/require"
)

// Only the ordinary reporting dependencies of an inert holder. The underlying
// mocks are not invoked, and no processing component is created or started.
func TestQualSP218Z2OrdinaryReportHolders(t *testing.T) {
	logs := &factoryMock.TxLogProcessorMock{}
	history := &historyMock.HistoryRepositoryStub{}
	holder := &managedProcessComponents{
		processComponents: &processComponents{
			txLogsProcessor:   logs,
			historyRepository: history,
		},
	}
	require.Same(t, logs, holder.TxLogsProcessor())
	require.Same(t, history, holder.HistoryRepository())
}
