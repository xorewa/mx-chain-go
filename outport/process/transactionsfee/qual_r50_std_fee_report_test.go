package transactionsfee

import (
	"errors"
	"math/big"
	"testing"

	"github.com/multiversx/mx-chain-core-go/core"
	"github.com/multiversx/mx-chain-core-go/data"
	"github.com/multiversx/mx-chain-core-go/data/outport"
	"github.com/multiversx/mx-chain-core-go/data/transaction"
	"github.com/multiversx/mx-chain-go/common"
	"github.com/multiversx/mx-chain-go/testscommon"
	"github.com/multiversx/mx-chain-go/testscommon/economicsmocks"
	"github.com/multiversx/mx-chain-go/testscommon/enableEpochsHandlerMock"
	"github.com/stretchr/testify/require"
)

func TestQualR50StdLegacyRelayFeeReport(t *testing.T) {
	arg := prepareMockArg()
	arg.EnableEpochsHandler = &enableEpochsHandlerMock.EnableEpochsHandlerStub{IsFlagEnabledInEpochCalled: func(flag core.EnableEpochFlag, epoch uint32) bool {
		require.Equal(t, uint32(3), epoch)
		return flag == common.FixRelayedBaseCostFlag
	}}
	// Report-only synthetic ordinary transactions; the fee calculator is an
	// independent, linear tariff fixture, not an execution/admission supplier.
	arg.TxFeeCalculator = &economicsmocks.EconomicsHandlerMock{
		ComputeGasLimitCalled: func(data.TransactionWithFeeHandler) uint64 { return 10 },
		ComputeTxFeeCalled: func(tx data.TransactionWithFeeHandler) *big.Int {
			return new(big.Int).SetUint64(tx.GetGasLimit() * tx.GetGasPrice())
		},
		ComputeTxFeeBasedOnGasUsedCalled: func(tx data.TransactionWithFeeHandler, used uint64) *big.Int {
			return new(big.Int).SetUint64(used * tx.GetGasPrice())
		},
		ComputeGasUsedAndFeeBasedOnRefundValueCalled: func(tx data.TransactionWithFeeHandler, refund *big.Int) (uint64, *big.Int) {
			fee := new(big.Int).Sub(new(big.Int).SetUint64(tx.GetGasLimit()*tx.GetGasPrice()), refund)
			return fee.Uint64() / tx.GetGasPrice(), fee
		},
	}
	inner := &transaction.Transaction{Nonce: 7, GasLimit: 20, GasPrice: 2, Value: big.NewInt(0)}
	wire, err := arg.Marshaller.Marshal(inner)
	require.NoError(t, err)
	arg.ArgsParser = &testscommon.ArgumentParserMock{ParseCallDataCalled: func(string) (string, [][]byte, error) { return core.RelayedTransaction, [][]byte{wire}, nil }}
	p, err := NewTransactionsFeeProcessor(arg)
	require.NoError(t, err)
	outer := &transaction.Transaction{GasPrice: 2, GasLimit: 30, Value: big.NewInt(0), Data: []byte("ordinary relay")}
	info := &outport.TxInfo{Transaction: outer, FeeInfo: &outport.FeeInfo{}}
	with := &transactionWithResults{txHandlerWithFeeInfo: info}
	tx, fee, ok := p.getFeeOfRelayedV1V2(with, 3)
	require.True(t, ok)
	require.Equal(t, uint64(7), tx.GetNonce())
	require.Equal(t, big.NewInt(60), fee)
	read := p.getUserTxOfRelayed(outer, 3)
	require.Equal(t, inner, read)
	holder := newTransactionsAndScrsHolder(1, 0)
	holder.txsWithResults["ordinary"] = with
	p.prepareNormalTxs(holder, 3)
	require.Equal(t, big.NewInt(60), info.GetFeeInfo().GetInitialPaidFee())
	require.Equal(t, uint64(30), info.GetFeeInfo().GetGasUsed())
	p.setGasUsedAndFeeBasedOnRefundValue(with, tx, big.NewInt(10), 3)
	require.Equal(t, uint64(25), info.GetFeeInfo().GetGasUsed())
	require.Equal(t, big.NewInt(50), info.GetFeeInfo().GetFee())
}

func TestQualR50StdFeeReportConfigurationUnavailable(t *testing.T) {
	arg := prepareMockArg()
	arg.PubKeyConverter = testscommon.NewPubkeyConverterMock(0)
	got, err := NewTransactionsFeeProcessor(arg)
	require.Error(t, err)
	require.Nil(t, got)
	var p *transactionsFeeProcessor
	require.True(t, p.IsInterfaceNil())
}

func TestQualR50StdOrdinaryFeeReportMissingParser(t *testing.T) {
	arg := prepareMockArg()
	arg.ArgsParser = &testscommon.ArgumentParserMock{ParseCallDataCalled: func(string) (string, [][]byte, error) {
		return "", nil, errors.New("ordinary report parser unavailable")
	}}
	p, err := NewTransactionsFeeProcessor(arg)
	require.NoError(t, err)
	tx := &transaction.Transaction{Data: []byte("ordinary memo"), GasLimit: 100, GasPrice: 2}
	info := &outport.TxInfo{Transaction: tx, FeeInfo: &outport.FeeInfo{GasUsed: 91, Fee: big.NewInt(182)}}
	report := &transactionWithResults{txHandlerWithFeeInfo: info}
	user, fee, ok := p.getFeeOfRelayedV1V2(report, 0)
	require.False(t, ok)
	require.Nil(t, user)
	require.Nil(t, fee)
	require.Nil(t, p.getUserTxOfRelayed(tx, 0))
	require.Equal(t, uint64(91), info.GetFeeInfo().GetGasUsed())
	require.Equal(t, big.NewInt(182), info.GetFeeInfo().GetFee())
	// An empty transaction detail cannot replace the fee report.
	empty := &outport.TxInfo{FeeInfo: &outport.FeeInfo{GasUsed: 91, Fee: big.NewInt(182)}}
	p.prepareTxWithResultsBasedOnLogs("ordinary", &transactionWithResults{txHandlerWithFeeInfo: empty}, nil, false, 0)
	require.Equal(t, uint64(91), empty.GetFeeInfo().GetGasUsed())
	require.Equal(t, big.NewInt(182), empty.GetFeeInfo().GetFee())
}
