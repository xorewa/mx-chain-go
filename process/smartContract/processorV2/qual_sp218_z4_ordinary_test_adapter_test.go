package processorV2

import (
	"testing"

	"github.com/multiversx/mx-chain-core-go/data"
	"github.com/multiversx/mx-chain-core-go/data/smartContractResult"
	"github.com/multiversx/mx-chain-go/testscommon"
	"github.com/stretchr/testify/require"
)

func TestQualSP218Z4OrdinaryTestAdapterReadback(t *testing.T) {
	args := createMockSmartContractProcessorArguments()
	calls := 0
	args.GasHandler = &testscommon.GasHandlerStub{InitCalled: func() { calls++ }}
	p, err := NewSmartContractProcessorV2(args)
	require.NoError(t, err)
	helper := NewTestScProcessor(p)
	require.Zero(t, helper.GetGasRemaining())
	require.Empty(t, helper.GetAllSCRs())
	require.NoError(t, helper.GetCompositeTestError())
	record := &smartContractResult.SmartContractResult{GasLimit: 17, Data: []byte("6f6b")}
	require.NoError(t, args.ScrForwarder.AddIntermediateTransactions([]data.TransactionHandler{record}, nil))
	require.Equal(t, uint64(17), helper.GetGasRemaining())
	require.Equal(t, []data.TransactionHandler{record}, helper.GetAllSCRs())
	require.NoError(t, helper.GetCompositeTestError())
	helper.CleanGasRefunded()
	require.Equal(t, 1, calls)
}
func TestQualSP218Z4OrdinaryErrorTextComposition(t *testing.T) {
	first := wrapErrorIfNotContains(nil, "first")
	require.EqualError(t, first, "first")
	require.Same(t, first, wrapErrorIfNotContains(first, "first"))
	require.EqualError(t, wrapErrorIfNotContains(first, "second"), "first: second")
}
