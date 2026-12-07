package transactionsfee

import (
	"bytes"
	"encoding/hex"
	"math/big"
	"testing"

	"github.com/multiversx/mx-chain-core-go/core"
	outportcore "github.com/multiversx/mx-chain-core-go/data/outport"
	"github.com/multiversx/mx-chain-core-go/data/smartContractResult"
	"github.com/multiversx/mx-chain-core-go/data/transaction"
	"github.com/multiversx/mx-chain-go/common"
	"github.com/multiversx/mx-chain-go/process/smartContract"
	"github.com/multiversx/mx-chain-go/testscommon/enableEpochsHandlerMock"
	"github.com/stretchr/testify/require"
)

// These are ordinary, synthetic accounting records. No transaction is submitted.
func TestOrdinaryTransferFeeReporting(t *testing.T) {
	t.Parallel()
	holder := bytes.Repeat([]byte{4}, 32)
	recipient := bytes.Repeat([]byte{5}, 32)
	contract := append(make([]byte, 10), bytes.Repeat([]byte{6}, 22)...)
	token := hex.EncodeToString([]byte("ART-abcdef"))
	for _, tc := range []struct {
		name    string
		data    string
		to      []byte
		fullGas bool
	}{
		{"EGLD", "", recipient, false},
		{"EGLD with memo", "memo", recipient, false},
		{"fungible", "ESDTTransfer@" + token + "@05", recipient, false},
		{"fungible with contract endpoint", "ESDTTransfer@" + token + "@05@616464", contract, true},
		{"NFT", "ESDTNFTTransfer@" + token + "@01@01@" + hex.EncodeToString(recipient), holder, false},
		{"NFT with contract endpoint", "ESDTNFTTransfer@" + token + "@01@01@" + hex.EncodeToString(contract) + "@616464", holder, true},
		{"multi token", "MultiESDTNFTTransfer@" + hex.EncodeToString(recipient) + "@01@" + token + "@00@05", holder, false},
		{"multi token with contract endpoint", "MultiESDTNFTTransfer@" + hex.EncodeToString(contract) + "@01@" + token + "@00@05@616464", holder, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			arg := prepareMockArg()
			arg.ArgsParser = smartContract.NewArgumentParser()
			calculator := createEconomicsData(arg.EnableEpochsHandler)
			arg.TxFeeCalculator = calculator
			reporter, err := NewTransactionsFeeProcessor(arg)
			require.NoError(t, err)
			tx := &transaction.Transaction{Nonce: 9, SndAddr: holder, RcvAddr: tc.to, GasLimit: 5000000, GasPrice: 1000000000, Data: []byte(tc.data), Value: big.NewInt(0)}
			record := &outportcore.TxInfo{Transaction: tx, FeeInfo: &outportcore.FeeInfo{Fee: big.NewInt(0)}}
			initial := calculator.ComputeTxFee(tx)
			gas := calculator.ComputeGasLimit(tx)
			if tc.fullGas {
				gas = tx.GasLimit
			}
			fee := calculator.ComputeTxFeeBasedOnGasUsed(tx, gas)
			if tc.fullGas {
				fee = initial
			}
			require.NoError(t, reporter.PutFeeAndGasUsed(&outportcore.TransactionPool{Transactions: map[string]*outportcore.TxInfo{"01": record}}, 0))
			require.Equal(t, gas, record.GetFeeInfo().GetGasUsed())
			require.Equal(t, fee, record.GetFeeInfo().GetFee())
			require.Equal(t, initial, record.GetFeeInfo().GetInitialPaidFee())
			require.False(t, record.GetFeeInfo().HadRefund)
		})
	}
}

func TestOrdinaryLegacyRelayFeeReporting(t *testing.T) {
	t.Parallel()
	for _, hasRefund := range []bool{false, true} {
		name := "initial fee"
		if hasRefund {
			name = "net settled fee"
		}
		t.Run(name, func(t *testing.T) {
			arg := prepareMockArg()
			arg.ArgsParser = smartContract.NewArgumentParser()
			arg.EnableEpochsHandler = &enableEpochsHandlerMock.EnableEpochsHandlerStub{
				IsFlagEnabledInEpochCalled: func(flag core.EnableEpochFlag, _ uint32) bool { return flag == common.FixRelayedBaseCostFlag },
			}
			calculator := arg.TxFeeCalculator
			payer := bytes.Repeat([]byte{4}, 32)
			holder := bytes.Repeat([]byte{5}, 32)
			recipient := bytes.Repeat([]byte{6}, 32)
			user := &transaction.Transaction{Nonce: 3, SndAddr: holder, RcvAddr: recipient, GasLimit: 2000000, GasPrice: 1000000000, Value: big.NewInt(5)}
			raw, err := arg.Marshaller.Marshal(user)
			require.NoError(t, err)
			outer := &transaction.Transaction{Nonce: 9, SndAddr: payer, RcvAddr: holder, GasLimit: 5000000, GasPrice: 1000000000, Value: big.NewInt(5), Data: []byte(core.RelayedTransaction + "@" + hex.EncodeToString(raw))}
			record := &outportcore.TxInfo{Transaction: outer, FeeInfo: &outportcore.FeeInfo{Fee: big.NewInt(0)}}
			hash := []byte("relay")
			pool := &outportcore.TransactionPool{Transactions: map[string]*outportcore.TxInfo{hex.EncodeToString(hash): record}}
			outerGas := calculator.ComputeGasLimit(outer)
			outerFee := calculator.ComputeTxFeeBasedOnGasUsed(outer, outerGas)
			initial := new(big.Int).Add(outerFee, calculator.ComputeTxFee(user))
			wantFee := new(big.Int).Set(initial)
			wantGas := new(big.Int).Div(new(big.Int).Set(initial), new(big.Int).SetUint64(outer.GasPrice)).Uint64()
			if hasRefund {
				refund := big.NewInt(1000000000000)
				userGas, userFee := calculator.ComputeGasUsedAndFeeBasedOnRefundValue(user, refund)
				wantGas = outerGas + userGas
				wantFee = new(big.Int).Add(outerFee, userFee)
				pool.SmartContractResults = map[string]*outportcore.SCRInfo{
					"02": {SmartContractResult: &smartContractResult.SmartContractResult{Nonce: 10, RcvAddr: payer, SndAddr: recipient, Value: refund, OriginalTxHash: hash, PrevTxHash: []byte("inner"), ReturnMessage: []byte(core.GasRefundForRelayerMessage)}, FeeInfo: &outportcore.FeeInfo{Fee: big.NewInt(0)}},
				}
			}
			reporter, err := NewTransactionsFeeProcessor(arg)
			require.NoError(t, err)
			require.NoError(t, reporter.PutFeeAndGasUsed(pool, 0))
			require.Equal(t, initial, record.GetFeeInfo().GetInitialPaidFee())
			require.Equal(t, wantFee, record.GetFeeInfo().GetFee())
			require.Equal(t, wantGas, record.GetFeeInfo().GetGasUsed())
			require.Equal(t, hasRefund, record.GetFeeInfo().HadRefund)
		})
	}
}
