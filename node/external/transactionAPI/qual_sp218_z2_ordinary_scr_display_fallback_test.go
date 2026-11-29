package transactionAPI

import (
	"errors"
	"math/big"
	"testing"

	"github.com/multiversx/mx-chain-core-go/data/smartContractResult"
	"github.com/multiversx/mx-chain-go/node/mock"
	"github.com/multiversx/mx-chain-go/testscommon"
	datafield "github.com/multiversx/mx-chain-vm-common-go/parsers/dataField"
	"github.com/stretchr/testify/require"
)

// Reporting only: an isolated synthetic record and a display encoder stub.
// Failure to encode the receiver list does not discard the remaining report.
func TestQualSP218Z2OrdinarySCRDisplayFallback(t *testing.T) {
	calls := 0
	reporter := &apiTransactionResultsProcessor{
		addressPubKeyConverter: &testscommon.PubkeyConverterStub{
			EncodeCalled: func(label []byte) (string, error) { return string(label), nil },
			EncodeSliceCalled: func(labels [][]byte) ([]string, error) {
				calls++
				require.Equal(t, [][]byte{[]byte("label")}, labels)
				return nil, errors.New("display conversion unavailable")
			},
		},
		dataFieldParser: &testscommon.DataFieldParserStub{
			ParseCalled: func(_, _, _ []byte, _, _ uint32) *datafield.ResponseParseData {
				return &datafield.ResponseParseData{
					Operation: "display", Receivers: [][]byte{[]byte("label")}, ReceiversShardID: []uint32{0},
				}
			},
		},
		shardCoordinator: mock.NewOneShardCoordinatorMock(),
		refundDetector:   NewRefundDetector(),
	}
	record := &smartContractResult.SmartContractResult{
		Value: big.NewInt(7), Data: []byte("note"), SndAddr: []byte("source"), RcvAddr: []byte("target"),
	}
	out := reporter.adaptSmartContractResult([]byte{1}, record, 0)
	require.Equal(t, 1, calls)
	require.Nil(t, out.Receivers)
	require.Equal(t, []uint32{0}, out.ReceiversShardIDs)
	require.Equal(t, "display", out.Operation)
	require.Equal(t, "note", out.Data)
	require.Equal(t, big.NewInt(7), out.Value)
}
