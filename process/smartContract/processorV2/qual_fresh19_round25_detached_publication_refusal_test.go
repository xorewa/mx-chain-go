package processorV2

import (
	"bytes"
	"math/big"
	"testing"

	"github.com/multiversx/mx-chain-core-go/core"
	"github.com/multiversx/mx-chain-core-go/data"
	"github.com/multiversx/mx-chain-core-go/data/transaction"
	"github.com/multiversx/mx-chain-go/process/mock"
	"github.com/multiversx/mx-chain-go/process/smartContract"
	"github.com/multiversx/mx-chain-go/vm"
	vmcommon "github.com/multiversx/mx-chain-vm-common-go"
	"github.com/stretchr/testify/require"
)

func TestQualFresh19Round25OrdinaryResultCannotPublishAsSettlement(t *testing.T) {
	sc := sp280AccountingProcessor(t)
	sc.argsParser = smartContract.NewArgumentParser()
	sc.scrForwarder = &mock.IntermediateTransactionHandlerMock{AddIntermediateTransactionsCalled: func([]data.TransactionHandler, []byte) error {
		t.Fatal("ordinary result entered protected publication")
		return nil
	}}
	sc.txFeeHandler = &mock.FeeAccumulatorStub{ProcessTransactionFeeCalled: func(*big.Int, *big.Int, []byte) { t.Fatal("unexpected fee") }}
	sc.txLogsProcessor = &mock.TxLogsProcessorStub{SaveLogCalled: func([]byte, data.TransactionHandler, []*vmcommon.LogEntry) error {
		t.Fatal("unexpected log")
		return nil
	}}
	tx := &transaction.Transaction{SndAddr: bytes.Repeat([]byte{1}, 32), RcvAddr: bytes.Repeat([]byte{2}, 32), Value: big.NewInt(0), Nonce: 7, GasLimit: 100, GasPrice: 5}
	hash, err := core.CalculateHash(sc.marshalizer, sc.hasher, tx)
	require.NoError(t, err)
	out := &vmcommon.VMOutput{ReturnCode: vmcommon.Ok, GasRemaining: 5}
	baseline, err := sc.nativeDestinationSettlementBaseline(tx, hash, out, 11)
	require.NoError(t, err)
	raw, err := sc.marshalizer.Marshal(baseline)
	require.NoError(t, err)

	// Only ordinary output is used: there is no protected result, resource
	// allocation, effect record, or source membership in this test.
	ordinary := *baseline
	ordinary.Data = []byte("ordinaryFunction")
	require.ErrorIs(t, sc.publishNativeDestinationSettlement(tx, hash, out, raw, &ordinary, 20, 0), vm.ErrDRWAExecution)
	changed := ordinary
	changed.Code = []byte("different ordinary data")
	require.ErrorIs(t, sc.publishNativeDestinationSettlement(tx, hash, out, raw, &changed, 20, 0), vm.ErrDRWAExecution)
	again, err := sc.marshalizer.Marshal(baseline)
	require.NoError(t, err)
	require.Equal(t, raw, again)
}
