package transactionAPI

import (
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"math/big"
	"testing"

	"github.com/multiversx/mx-chain-core-go/core"
	"github.com/multiversx/mx-chain-core-go/data/transaction"
	"github.com/multiversx/mx-chain-go/testscommon"
	datafield "github.com/multiversx/mx-chain-vm-common-go/parsers/dataField"
	"github.com/stretchr/testify/require"
)

// Detached, already parsed ordinary report observations; no transfer data,
// execution, or admission is involved.
func TestQualSP247OrdinaryOrderedReportReadback(t *testing.T) {
	type leg struct {
		asset, quantity, receiver string
		shard                     uint32
	}
	observations := []leg{
		{"EGLD", "7", "receiver-a", 2},
		{"SAMPLE-000001", "18446744073709551617", "receiver-b", 1},
		{"SAMPLE-000001", "3", "receiver-a", 2},
		{"OTHER-000002", "11", "receiver-c", 0},
	}
	for shift := range observations {
		t.Run(fmt.Sprintf("rotation_%d", shift), func(t *testing.T) {
			want := datafield.ResponseParseData{Operation: "ordinary-report"}
			var addresses []string
			for i := range observations {
				item := observations[(shift+i)%len(observations)]
				want.Tokens = append(want.Tokens, item.asset)
				want.ESDTValues = append(want.ESDTValues, item.quantity)
				want.Receivers = append(want.Receivers, []byte(item.receiver))
				want.ReceiversShardID = append(want.ReceiversShardID, item.shard)
				addresses = append(addresses, item.receiver)
			}
			args := createMockArgAPITransactionProcessor()
			args.AddressPubKeyConverter = &testscommon.PubkeyConverterStub{
				SilentEncodeCalled: func(b []byte, _ core.Logger) string { return string(b) },
				EncodeSliceCalled: func(b [][]byte) ([]string, error) {
					var result []string
					for _, address := range b {
						result = append(result, string(address))
					}
					return result, nil
				},
			}
			calls := 0
			args.DataFieldParser = &testscommon.DataFieldParserStub{
				ParseCalled: func(data, _, _ []byte, _, epoch uint32) *datafield.ResponseParseData {
					calls++
					require.Equal(t, []byte("report observation"), data)
					require.Equal(t, uint32(9), epoch)
					return &want
				},
			}
			reporter, err := NewAPITransactionProcessor(args)
			require.NoError(t, err)
			raw, err := args.Marshalizer.Marshal(&transaction.Transaction{
				Value: big.NewInt(0), Data: []byte("report observation"),
				SndAddr: []byte("source"), RcvAddr: []byte("destination"),
			})
			require.NoError(t, err)
			report, err := reporter.UnmarshalTransaction(raw, transaction.TxTypeNormal, 9)
			require.NoError(t, err)
			require.Equal(t, 1, calls)
			require.Equal(t, want.Tokens, report.Tokens)
			require.Equal(t, want.ESDTValues, report.ESDTValues)
			require.Equal(t, addresses, report.Receivers)
			require.Equal(t, want.ReceiversShardID, report.ReceiversShardIDs)
			require.Equal(t, want.Operation, report.Operation)
			wire, err := json.Marshal(report)
			require.NoError(t, err)
			t.Logf("ordinary-ordered-report %d %x", shift, sha256.Sum256(wire))
		})
	}
}
