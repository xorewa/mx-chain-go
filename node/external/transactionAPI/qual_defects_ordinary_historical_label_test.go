package transactionAPI

import (
	"math/big"
	"testing"

	"github.com/multiversx/mx-chain-core-go/core"
	"github.com/multiversx/mx-chain-core-go/data/transaction"
	"github.com/multiversx/mx-chain-go/testscommon"
	"github.com/stretchr/testify/require"
)

// Ordinary already-decoded records use distinct historical display type
// labels. The dispatcher must retain the same plain DTO fields for both.
// Nothing here forms, signs, validates, submits or executes a transaction.
func TestQualDefectsOrdinaryHistoricalDisplayLabel(t *testing.T) {
	processor := &apiTransactionProcessor{txUnmarshaller: &txUnmarshaller{
		addressPubKeyConverter: &testscommon.PubkeyConverterStub{
			SilentEncodeCalled: func(label []byte, _ core.Logger) string { return "label:" + string(label) },
		},
	}}
	value, ok := new(big.Int).SetString("9007199254740997", 10)
	require.True(t, ok)
	record := &transaction.Transaction{
		Nonce: 23, Value: value, SndAddr: []byte("from"), RcvAddr: []byte("to"),
		SndUserName: []byte("sender"), RcvUserName: []byte("reader"),
		GasPrice: 19, GasLimit: 105, Data: []byte("ordinary memo"), Version: 1, ChainID: []byte("display"),
	}
	for _, typ := range []transaction.TxType{transaction.TxTypeNormal, transaction.TxTypeInvalid} {
		t.Run(string(typ), func(t *testing.T) {
			want := &transaction.ApiTransactionResult{
				Tx: record, Type: string(typ), Nonce: 23, Value: "9007199254740997",
				Sender: "label:from", Receiver: "label:to", SenderUsername: []byte("sender"),
				ReceiverUsername: []byte("reader"), GasPrice: 19, GasLimit: 105,
				Data: []byte("ordinary memo"), Version: 1, ChainID: "display",
			}
			require.Equal(t, want, processor.castObjToTransaction(record, typ))
		})
	}
}
