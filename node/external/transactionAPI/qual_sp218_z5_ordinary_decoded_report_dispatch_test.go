package transactionAPI

import (
	"math/big"
	"testing"

	"github.com/multiversx/mx-chain-core-go/core"
	"github.com/multiversx/mx-chain-core-go/data/rewardTx"
	"github.com/multiversx/mx-chain-core-go/data/smartContractResult"
	"github.com/multiversx/mx-chain-core-go/data/transaction"
	"github.com/multiversx/mx-chain-core-go/data/vm"
	"github.com/multiversx/mx-chain-go/testscommon"
	"github.com/stretchr/testify/require"
)

// The ordinary public report dispatcher converts already-decoded, local mock
// records to display DTOs. No transaction or state operation is performed.
func TestQualSP218Z5OrdinaryDecodedReportDispatch(t *testing.T) {
	t.Parallel()
	p := &apiTransactionProcessor{txUnmarshaller: &txUnmarshaller{addressPubKeyConverter: &testscommon.PubkeyConverterStub{
		LenCalled:          func() int { return 6 },
		SilentEncodeCalled: func(label []byte, _ core.Logger) string { return "display:" + string(label) },
	}}}
	t.Run("ordinary memo", func(t *testing.T) {
		record := &transaction.Transaction{Nonce: 15, Value: big.NewInt(37), SndAddr: []byte("source"), RcvAddr: []byte("target"), SndUserName: []byte("from"), RcvUserName: []byte("to"), GasPrice: 11, GasLimit: 90, Data: []byte("memo"), Version: 1, ChainID: []byte("local-display")}
		want := &transaction.ApiTransactionResult{Tx: record, Type: string(transaction.TxTypeNormal), Nonce: 15, Value: "37", Sender: "display:source", Receiver: "display:target", SenderUsername: []byte("from"), ReceiverUsername: []byte("to"), GasPrice: 11, GasLimit: 90, Data: []byte("memo"), Version: 1, ChainID: "local-display"}
		require.Equal(t, want, p.castObjToTransaction(record, transaction.TxTypeNormal))
	})
	t.Run("reward display", func(t *testing.T) {
		record := &rewardTx.RewardTx{Round: 19, Epoch: 4, Value: big.NewInt(8), RcvAddr: []byte("target")}
		want := &transaction.ApiTransactionResult{Tx: record, Type: string(transaction.TxTypeReward), Round: 19, Epoch: 4, Value: "8", Sender: "metachain", Receiver: "display:target", SourceShard: core.MetachainShardId}
		require.Equal(t, want, p.castObjToTransaction(record, transaction.TxTypeReward))
	})
	t.Run("result display", func(t *testing.T) {
		record := &smartContractResult.SmartContractResult{Nonce: 20, Value: big.NewInt(6), SndAddr: []byte("source"), RcvAddr: []byte("target"), Data: []byte("report"), GasPrice: 9, GasLimit: 70, PrevTxHash: []byte{0x10, 0x05}, OriginalTxHash: []byte{0x90, 0x01}, ReturnMessage: []byte("shown")}
		want := &transaction.ApiTransactionResult{Tx: record, Type: string(transaction.TxTypeUnsigned), Nonce: 20, Value: "6", Sender: "display:source", Receiver: "display:target", Data: []byte("report"), GasPrice: 9, GasLimit: 70, PreviousTransactionHash: "1005", OriginalTransactionHash: "9001", ReturnMessage: "shown", CallType: vm.DirectCallStr}
		require.Equal(t, want, p.castObjToTransaction(record, transaction.TxTypeUnsigned))
	})
}
