package processorV2

import (
	"testing"

	"github.com/multiversx/mx-chain-go/process"
	"github.com/multiversx/mx-chain-go/process/mock"
	"github.com/stretchr/testify/require"
)

type z4Broad2BasicForwarder struct {
	process.IntermediateTransactionHandler
}

func TestQualSP218Z4Broad2OrdinaryOptionalTestAdapterReadback(t *testing.T) {
	args := createMockSmartContractProcessorArguments()
	args.ScrForwarder = &z4Broad2BasicForwarder{&mock.IntermediateTransactionHandlerMock{}}
	args.TxLogsProcessor = &mock.TxLogsProcessorStub{}
	processor, err := NewSmartContractProcessorV2(args)
	require.NoError(t, err)
	adapter := NewTestScProcessor(processor)
	require.Empty(t, adapter.GetAllSCRs())
	require.Zero(t, adapter.GetGasRemaining())
	require.NoError(t, adapter.GetCompositeTestError())
}
