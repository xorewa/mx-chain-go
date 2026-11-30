package transactionAPI

import (
	"bytes"
	"encoding/hex"
	"github.com/multiversx/mx-chain-core-go/core/pubkeyConverter"
	"github.com/multiversx/mx-chain-core-go/data/rewardTx"
	"github.com/multiversx/mx-chain-core-go/data/transaction"
	"github.com/multiversx/mx-chain-core-go/marshal"
	"github.com/multiversx/mx-chain-go/process/mock"
	"github.com/multiversx/mx-chain-go/testscommon"
	"github.com/multiversx/mx-chain-go/testscommon/enableEpochsHandlerMock"
	"github.com/multiversx/mx-chain-go/txcache"
	datafield "github.com/multiversx/mx-chain-vm-common-go/parsers/dataField"
	"github.com/stretchr/testify/require"
	"math/big"
	"testing"
)

func TestQualSP218Z4BroadOrdinaryAPITransactionReadback(t *testing.T) {
	converter, err := pubkeyConverter.NewBech32PubkeyConverter(32, "erd")
	require.NoError(t, err)
	sender, receiver := bytes.Repeat([]byte{0x31}, 32), bytes.Repeat([]byte{0x32}, 32)
	senderText, err := converter.Encode(sender)
	require.NoError(t, err)
	receiverText, err := converter.Encode(receiver)
	require.NoError(t, err)
	marshaller := &marshal.GogoProtoMarshalizer{}
	coordinator := mock.NewMultiShardsCoordinatorMock(2)
	parser := &testscommon.DataFieldParserStub{ParseCalled: func(_ []byte, _, _ []byte, _ uint32, epoch uint32) *datafield.ResponseParseData {
		require.Equal(t, uint32(9), epoch)
		return &datafield.ResponseParseData{}
	}}
	proc := &apiTransactionProcessor{
		addressPubKeyConverter: converter, shardCoordinator: coordinator,
		txUnmarshaller: newTransactionUnmarshaller(marshaller, converter, parser, coordinator, enableEpochsHandlerMock.NewEnableEpochsHandlerStub()),
	}
	tx := &transaction.Transaction{Nonce: 12, Value: big.NewInt(17), SndAddr: sender, RcvAddr: receiver, GasPrice: 100, GasLimit: 800, Data: []byte("ordinary memo")}
	serialized, err := marshaller.Marshal(tx)
	require.NoError(t, err)
	result, err := proc.UnmarshalTransaction(serialized, transaction.TxTypeNormal, 9)
	require.NoError(t, err)
	require.Equal(t, uint64(12), result.Nonce)
	require.Equal(t, "17", result.Value)
	require.Equal(t, senderText, result.Sender)
	require.Equal(t, receiverText, result.Receiver)
	require.Equal(t, tx.Data, result.Data)
	require.Equal(t, uint64(800), result.GasLimit)
	hash := []byte("ordinary tx")
	displayed := proc.getFieldGettersForTx(&txcache.WrappedTransaction{Tx: tx, TxHash: hash}, transaction.TxTypeNormal)
	require.Equal(t, hex.EncodeToString(hash), displayed[hashField])
	require.Equal(t, senderText, displayed[senderField])
	require.Equal(t, receiverText, displayed[receiverField])
	require.Equal(t, "17", displayed[valueField])
	reward := &rewardTx.RewardTx{Round: 7, Epoch: 9, Value: big.NewInt(4), RcvAddr: receiver}
	serialized, err = marshaller.Marshal(reward)
	require.NoError(t, err)
	rewardResult, err := proc.UnmarshalTransaction(serialized, transaction.TxTypeReward, 9)
	require.NoError(t, err)
	require.Equal(t, "4", rewardResult.Value)
	require.Equal(t, receiverText, rewardResult.Receiver)
	displayed = proc.getFieldGettersForTx(&txcache.WrappedTransaction{Tx: reward, TxHash: hash}, transaction.TxTypeReward)
	require.Equal(t, "metachain", displayed[senderField])
	require.Equal(t, receiverText, displayed[receiverField])
	require.Equal(t, "4", displayed[valueField])
}
