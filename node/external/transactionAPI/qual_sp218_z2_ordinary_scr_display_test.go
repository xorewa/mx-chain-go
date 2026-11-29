package transactionAPI

import (
	"math/big"
	"testing"

	"github.com/multiversx/mx-chain-core-go/core"
	"github.com/multiversx/mx-chain-core-go/data/smartContractResult"
	"github.com/multiversx/mx-chain-core-go/data/transaction"
	"github.com/multiversx/mx-chain-core-go/data/vm"
	"github.com/multiversx/mx-chain-go/node/mock"
	"github.com/multiversx/mx-chain-go/testscommon"
	datafield "github.com/multiversx/mx-chain-vm-common-go/parsers/dataField"
	"github.com/stretchr/testify/require"
)

// The input is an inert display record, not a submitted transaction or a
// contract result produced by execution. All identifiers are display labels.
func TestQualSP218Z2OrdinarySCRResultDisplay(t *testing.T) {
	t.Parallel()
	const decimal = "18446744073709551617"
	value, ok := new(big.Int).SetString(decimal, 10)
	require.True(t, ok)
	record := &smartContractResult.SmartContractResult{
		Nonce: 17, Value: value, SndAddr: []byte("source"), RcvAddr: []byte("target"),
		Data: []byte("ordinary note"), PrevTxHash: []byte{0x01, 0x2a},
		OriginalTxHash: []byte{0x03, 0x04}, ReturnMessage: []byte("displayed"),
		GasLimit: 23, GasPrice: 31,
	}
	encoderCalls, parserCalls, arrayCalls := 0, 0, 0
	reporter := &apiTransactionResultsProcessor{
		addressPubKeyConverter: &testscommon.PubkeyConverterStub{
			EncodeCalled: func(label []byte) (string, error) {
				encoderCalls++
				if len(label) == 0 {
					return "", nil
				}
				return "label:" + string(label), nil
			},
			EncodeSliceCalled: func(labels [][]byte) ([]string, error) {
				arrayCalls++
				require.Equal(t, [][]byte{[]byte("first"), []byte("second")}, labels)
				return []string{"label:first", "label:second"}, nil
			},
		},
		dataFieldParser: &testscommon.DataFieldParserStub{
			ParseCalled: func(note, source, target []byte, shards, epoch uint32) *datafield.ResponseParseData {
				parserCalls++
				require.Equal(t, []byte("ordinary note"), note)
				require.Equal(t, []byte("source"), source)
				require.Equal(t, []byte("target"), target)
				require.Equal(t, uint32(1), shards)
				require.Equal(t, uint32(7), epoch)
				// Supply only already-presented labels, without interpreting an operation.
				return &datafield.ResponseParseData{
					Operation: "display", Function: "caption",
					ESDTValues: []string{"19", "29"}, Tokens: []string{"ITEM-one", "ITEM-two"},
					Receivers: [][]byte{[]byte("first"), []byte("second")}, ReceiversShardID: []uint32{0, 0},
				}
			},
		},
		shardCoordinator: mock.NewOneShardCoordinatorMock(),
		refundDetector:   NewRefundDetector(),
	}
	got := reporter.adaptSmartContractResult([]byte{0xab, 0x00}, record, 7)
	wantValue, ok := new(big.Int).SetString(decimal, 10)
	require.True(t, ok)
	want := &transaction.ApiSmartContractResult{
		Hash: "ab00", Nonce: 17, Value: wantValue, Data: "ordinary note",
		PrevTxHash: "012a", OriginalTxHash: "0304", GasLimit: 23, GasPrice: 31,
		ReturnMessage: "displayed", SndAddr: "label:source", RcvAddr: "label:target",
		Operation: "display", Function: "caption", ESDTValues: []string{"19", "29"},
		Tokens: []string{"ITEM-one", "ITEM-two"}, Receivers: []string{"label:first", "label:second"},
		ReceiversShardIDs: []uint32{0, 0},
	}
	require.Equal(t, want, got)
	require.Equal(t, 4, encoderCalls)
	require.Equal(t, 1, parserCalls)
	require.Equal(t, 1, arrayCalls)
}

// A second public display representation of the same ordinary record family
// has decimal strings and optional fields, rather than numeric pointers.
func TestQualSP218Z2OrdinaryUnsignedDisplay(t *testing.T) {
	t.Parallel()
	record := &smartContractResult.SmartContractResult{
		Nonce: 129, Value: big.NewInt(37), SndAddr: []byte("sender"), RcvAddr: []byte("target"),
		Data: []byte("memo"), GasPrice: 11, GasLimit: 25, PrevTxHash: []byte{0x0a, 0x0b},
		OriginalTxHash: []byte{0x00, 0xc1}, ReturnMessage: []byte("shown"),
	}
	calls := 0
	u := &txUnmarshaller{addressPubKeyConverter: &testscommon.PubkeyConverterStub{
		LenCalled: func() int { return 6 },
		SilentEncodeCalled: func(label []byte, _ core.Logger) string {
			calls++
			return "label:" + string(label)
		},
	}}
	got := u.prepareUnsignedTx(record)
	want := &transaction.ApiTransactionResult{
		Tx: record, Type: string(transaction.TxTypeUnsigned), Nonce: 129, Value: "37",
		Sender: "label:sender", Receiver: "label:target", GasPrice: 11, GasLimit: 25,
		Data: []byte("memo"), PreviousTransactionHash: "0a0b", OriginalTransactionHash: "00c1",
		ReturnMessage: "shown", CallType: vm.DirectCallStr,
	}
	require.Equal(t, want, got)
	require.Equal(t, 2, calls)
}
