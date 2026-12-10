package transactionAPI

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"math"
	"math/big"
	"strings"
	"testing"

	"github.com/multiversx/mx-chain-core-go/core"
	"github.com/multiversx/mx-chain-core-go/core/pubkeyConverter"
	"github.com/multiversx/mx-chain-core-go/data/smartContractResult"
	"github.com/multiversx/mx-chain-core-go/data/transaction"
	"github.com/multiversx/mx-chain-core-go/marshal"
	datafield "github.com/multiversx/mx-chain-vm-common-go/parsers/dataField"
	"github.com/stretchr/testify/require"
)

// Ordinary historical display fixtures; the native data-field parser reads
// the existing encoding forms without executing either record.
func TestQualSP263OrdinaryNativeMultiDisplay(t *testing.T) {
	mar := &marshal.GogoProtoMarshalizer{}
	converter, err := pubkeyConverter.NewBech32PubkeyConverter(32, "erd")
	require.NoError(t, err)
	args := createMockArgAPITransactionProcessor()
	args.Marshalizer = mar
	args.AddressPubKeyConverter = converter
	args.DataFieldParser, err = datafield.NewOperationDataFieldParser(&datafield.ArgsOperationDataFieldParser{
		AddressLength: converter.Len(), Marshalizer: mar, RelayedTransactionsV1V2DisableEpoch: math.MaxUint32,
	})
	require.NoError(t, err)
	processor, err := NewAPITransactionProcessor(args)
	require.NoError(t, err)
	sender, recipient := bytes.Repeat([]byte{0x31}, 32), bytes.Repeat([]byte{0x42}, 32)
	address, err := converter.Encode(recipient)
	require.NoError(t, err)
	legs := []string{"03", hex.EncodeToString([]byte("FIRST-abcdef")), "00", "07",
		hex.EncodeToString([]byte("SECOND-abcdef")), "0102", "0b",
		hex.EncodeToString([]byte("FIRST-abcdef")), "00", "0d"}
	sourceFields := append([]string{core.BuiltInFunctionMultiESDTNFTTransfer, hex.EncodeToString(recipient)}, legs...)
	destinationFields := append([]string{core.BuiltInFunctionMultiESDTNFTTransfer}, legs...)
	source := &transaction.Transaction{Value: big.NewInt(0), SndAddr: sender, RcvAddr: sender, Data: []byte(strings.Join(sourceFields, "@"))}
	destination := &smartContractResult.SmartContractResult{Value: big.NewInt(0), SndAddr: sender, RcvAddr: recipient, Data: []byte(strings.Join(destinationFields, "@"))}
	sourceBytes, err := mar.Marshal(source)
	require.NoError(t, err)
	destinationBytes, err := mar.Marshal(destination)
	require.NoError(t, err)
	for _, tc := range []struct {
		name string
		raw  []byte
		typ  transaction.TxType
	}{
		{"source_record", sourceBytes, transaction.TxTypeNormal},
		{"destination_record", destinationBytes, transaction.TxTypeUnsigned},
	} {
		t.Run(tc.name, func(t *testing.T) {
			view, err := processor.UnmarshalTransaction(tc.raw, tc.typ, 1)
			require.NoError(t, err)
			require.Equal(t, core.BuiltInFunctionMultiESDTNFTTransfer, view.Operation)
			require.Equal(t, []string{"FIRST-abcdef", "SECOND-abcdef-0102", "FIRST-abcdef"}, view.Tokens)
			require.Equal(t, []string{"7", "11", "13"}, view.ESDTValues)
			require.Equal(t, []string{address, address, address}, view.Receivers)
			require.Len(t, view.ReceiversShardIDs, 3)
			require.Equal(t, view.ReceiversShardIDs[0], view.ReceiversShardIDs[1])
			require.Equal(t, view.ReceiversShardIDs[0], view.ReceiversShardIDs[2])
			raw, err := json.Marshal(view)
			require.NoError(t, err)
			t.Logf("ordinary-native-display %s %x", tc.name, sha256.Sum256(raw))
		})
	}
}
