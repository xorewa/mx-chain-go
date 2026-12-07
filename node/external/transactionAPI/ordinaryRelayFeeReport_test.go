package transactionAPI

import (
	"bytes"
	"encoding/hex"
	"math/big"
	"testing"

	"github.com/multiversx/mx-chain-core-go/core"
	"github.com/multiversx/mx-chain-core-go/data/transaction"
	"github.com/multiversx/mx-chain-core-go/marshal"
	"github.com/multiversx/mx-chain-go/common"
	"github.com/multiversx/mx-chain-go/node/external/timemachine/fee"
	"github.com/multiversx/mx-chain-go/process/smartContract"
	"github.com/multiversx/mx-chain-go/testscommon/enableEpochsHandlerMock"
	"github.com/stretchr/testify/require"
)

func TestOrdinaryLegacyV2RelayAPIReportsCombinedFee(t *testing.T) {
	t.Parallel()
	flags := &enableEpochsHandlerMock.EnableEpochsHandlerStub{IsFlagEnabledInEpochCalled: func(flag core.EnableEpochFlag, _ uint32) bool {
		return flag == common.FixRelayedBaseCostFlag || flag == common.GasPriceModifierFlag
	}}
	econ := createEconomicsData(flags)
	f, err := fee.NewFeeComputer(econ)
	require.NoError(t, err)
	calculator := fee.NewTestFeeComputer(f)
	reporter := newGasUsedAndFeeProcessor(calculator, pubKeyConverter, smartContract.NewArgumentParser(), &marshal.JsonMarshalizer{}, flags)
	payer := bytes.Repeat([]byte{2}, 32)
	customer := bytes.Repeat([]byte{3}, 32)
	recipient := bytes.Repeat([]byte{4}, 32)
	// A synthetic historical accounting record, not transaction admission or submission.
	payload := []byte(core.RelayedTransactionV2 + "@" + hex.EncodeToString(recipient) + "@01@" + hex.EncodeToString([]byte("memo")) + "@0102")
	outer := &transaction.Transaction{SndAddr: payer, RcvAddr: customer, GasLimit: 3_000_000, GasPrice: 1_000_000_000, Value: big.NewInt(0), Data: payload}
	record := &transaction.ApiTransactionResult{Tx: outer, Data: payload, IsRelayed: true, GasLimit: outer.GasLimit, GasPrice: outer.GasPrice}
	baseGas := calculator.ComputeGasLimit(record)
	baseFee := calculator.ComputeTxFeeBasedOnGasUsed(record, baseGas)
	inner := &transaction.ApiTransactionResult{Tx: &transaction.Transaction{SndAddr: customer, RcvAddr: recipient, Nonce: 1, Data: []byte("memo"), Value: big.NewInt(0), GasLimit: outer.GasLimit - baseGas, GasPrice: outer.GasPrice}}
	wantFee := new(big.Int).Add(baseFee, calculator.ComputeTransactionFee(inner))
	reporter.computeAndAttachGasUsedAndFee(record)
	require.Equal(t, wantFee.String(), record.InitiallyPaidFee)
	require.Equal(t, wantFee.String(), record.Fee)
	require.Equal(t, new(big.Int).Div(wantFee, new(big.Int).SetUint64(outer.GasPrice)).Uint64(), record.GasUsed)
}
