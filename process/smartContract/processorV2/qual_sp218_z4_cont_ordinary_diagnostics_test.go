package processorV2

import (
	"encoding/hex"
	"github.com/multiversx/mx-chain-core-go/core"
	"github.com/multiversx/mx-chain-core-go/data"
	"github.com/multiversx/mx-chain-core-go/data/smartContractResult"
	"github.com/multiversx/mx-chain-core-go/data/transaction"
	"github.com/multiversx/mx-chain-go/common"
	"github.com/multiversx/mx-chain-go/process/mock"
	"github.com/multiversx/mx-chain-go/testscommon/enableEpochsHandlerMock"
	"github.com/stretchr/testify/require"
	"testing"
)

// This is the integration-test adapter's ordinary application diagnostic
// formatting, not execution of a contract or a transaction.
func TestQualSP218Z4ContOrdinaryDiagnosticComposition(t *testing.T) {
	logRecords := []data.LogDataHandler{&transaction.LogData{Log: &transaction.Log{Events: []*transaction.Event{
		{Identifier: []byte("ordinary"), Topics: [][]byte{[]byte("ignored")}},
		{Identifier: []byte(core.SignalErrorOperation), Topics: [][]byte{[]byte("call"), []byte("service busy")}},
		{Identifier: []byte(core.SignalErrorOperation), Topics: [][]byte{[]byte("call"), []byte("service busy")}},
	}}}}
	cleanCalls, blockCalls := 0, 0
	logs := &mock.TxLogsProcessorStub{GetAllCurrentLogsCalled: func() []data.LogDataHandler { return logRecords }, CleanCalled: func() { cleanCalls++ }}
	forwarder := &mock.IntermediateTransactionHandlerMock{CreateBlockStartedCalled: func() { blockCalls++ }}
	args := createMockSmartContractProcessorArguments()
	args.TxLogsProcessor = logs
	args.ScrForwarder = forwarder
	args.EnableEpochsHandler = enableEpochsHandlerMock.NewEnableEpochsHandlerStub(common.CleanUpInformativeSCRsFlag)
	processor, err := NewSmartContractProcessorV2(args)
	require.NoError(t, err)
	adapter := NewTestScProcessor(processor)
	// Ordinary non-SCR records are not interpreted as a contract diagnostic.
	require.NoError(t, forwarder.AddIntermediateTransactions([]data.TransactionHandler{&transaction.Transaction{Data: []byte("ordinary record")}}, nil))
	require.EqualError(t, adapter.GetCompositeTestError(), "service busy")
	require.Equal(t, 1, cleanCalls)
	require.Equal(t, 1, blockCalls)
	record := &smartContractResult.SmartContractResult{Data: []byte(hex.EncodeToString([]byte("result unavailable")))}
	require.NoError(t, forwarder.AddIntermediateTransactions([]data.TransactionHandler{record}, nil))
	require.EqualError(t, adapter.GetCompositeTestError(), "service busy: result unavailable")
}
