package transactionsfee

import (
	"math/big"
	"testing"

	"github.com/multiversx/mx-chain-core-go/core"
	outportcore "github.com/multiversx/mx-chain-core-go/data/outport"
	"github.com/multiversx/mx-chain-core-go/data/transaction"
	"github.com/multiversx/mx-chain-go/common"
	"github.com/multiversx/mx-chain-go/testscommon"
	"github.com/multiversx/mx-chain-go/testscommon/enableEpochsHandlerMock"
	"github.com/stretchr/testify/require"
)

// Historical fee reporting accepts already-decoded ordinary transaction
// representations. This fixture uses only in-memory reporting DTOs, does
// not submit or execute a transaction, and does not sign or verify anything.
func TestQualSP218OrdinaryHistoricalFeeObservation(t *testing.T) {
	for _, version := range []string{core.RelayedTransaction, core.RelayedTransactionV2} {
		t.Run(version, func(t *testing.T) {
			arg := prepareMockArg()
			arg.EnableEpochsHandler = &enableEpochsHandlerMock.EnableEpochsHandlerStub{
				IsFlagEnabledInEpochCalled: func(flag core.EnableEpochFlag, epoch uint32) bool {
					return flag == common.RelayedTransactionsV1V2DisableFlag && epoch == 2
				},
			}
			outer := &transaction.Transaction{
				Data: []byte("historical report"), RcvAddr: []byte("sender label"),
				GasLimit: 500000, GasPrice: 1000000000, Value: big.NewInt(0),
			}
			want := &transaction.Transaction{
				RcvAddr: []byte("recipient label"), SndAddr: []byte("sender label"),
				Nonce: 7, Data: []byte("memo"), Signature: []byte("archive label"),
				Value: big.NewInt(0), GasPrice: outer.GasPrice,
				GasLimit: outer.GasLimit - arg.TxFeeCalculator.ComputeGasLimit(outer),
			}
			encoded, err := arg.Marshaller.Marshal(want)
			require.NoError(t, err)
			args := [][]byte{encoded}
			if version == core.RelayedTransactionV2 {
				args = [][]byte{want.RcvAddr, {7}, want.Data, want.Signature}
			}
			arg.ArgsParser = &testscommon.ArgumentParserMock{
				ParseCallDataCalled: func(data string) (string, [][]byte, error) {
					require.Equal(t, string(outer.Data), data)
					return version, args, nil
				},
			}
			p, err := NewTransactionsFeeProcessor(arg)
			require.NoError(t, err)
			observer := &transactionWithResults{txHandlerWithFeeInfo: &outportcore.TxInfo{Transaction: outer, FeeInfo: &outportcore.FeeInfo{}}}
			result, fee, found := p.getFeeOfRelayedV1V2(observer, 1)
			require.True(t, found)
			require.Equal(t, want, result)
			wantFee := new(big.Int).Add(
				arg.TxFeeCalculator.ComputeTxFeeBasedOnGasUsed(outer, arg.TxFeeCalculator.ComputeGasLimit(outer)),
				arg.TxFeeCalculator.ComputeTxFee(want),
			)
			require.Equal(t, wantFee, fee)
			require.Equal(t, want, p.getUserTxOfRelayed(outer, 1))
			// A later reporting epoch does not interpret this historic format.
			// The archived DTO is unchanged.
			result, fee, found = p.getFeeOfRelayedV1V2(observer, 2)
			require.False(t, found)
			require.Nil(t, result)
			require.Nil(t, fee)
			require.Nil(t, p.getUserTxOfRelayed(outer, 2))
		})
	}
}
