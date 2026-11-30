package transactionAPI

import (
	"bytes"
	"math/big"
	"testing"

	"github.com/multiversx/mx-chain-core-go/core/pubkeyConverter"
	"github.com/multiversx/mx-chain-core-go/data/transaction"
	"github.com/stretchr/testify/require"

	"github.com/multiversx/mx-chain-go/process/mock"
	"github.com/multiversx/mx-chain-go/txcache"
)

// Detached public report values only. The short signature labels are display
// bytes, not signatures. Nothing is signed, submitted, validated or executed.
func TestQualSP218Z6OrdinaryOptionalTransactionDisplay(t *testing.T) {
	converter, err := pubkeyConverter.NewBech32PubkeyConverter(32, "erd")
	require.NoError(t, err)
	proc := &apiTransactionProcessor{addressPubKeyConverter: converter, shardCoordinator: mock.NewMultiShardsCoordinatorMock(2)}
	sender, receiver := bytes.Repeat([]byte{0x31}, 32), bytes.Repeat([]byte{0x32}, 32)
	guardian, relayer := bytes.Repeat([]byte{0x33}, 32), bytes.Repeat([]byte{0x34}, 32)
	guardianText, err := converter.Encode(guardian)
	require.NoError(t, err)
	relayerText, err := converter.Encode(relayer)
	require.NoError(t, err)
	senderText, err := converter.Encode(sender)
	require.NoError(t, err)
	receiverText, err := converter.Encode(receiver)
	require.NoError(t, err)
	base := transaction.Transaction{Nonce: 12, Value: big.NewInt(17), SndAddr: sender, RcvAddr: receiver, Signature: []byte{0x11, 0x22}}
	for _, tc := range []struct {
		name  string
		apply func(*transaction.Transaction)
		want  map[string]string
		omit  []string
	}{
		{"guardian report", func(tx *transaction.Transaction) {
			tx.GuardianAddr, tx.GuardianSignature = guardian, []byte{0x33, 0x44}
		}, map[string]string{signatureField: "1122", guardianField: guardianText, guardianSignatureField: "3344"}, []string{relayerField, relayerSignatureField}},
		{"relayer report", func(tx *transaction.Transaction) {
			tx.RelayerAddr, tx.RelayerSignature = relayer, []byte{0x55, 0x66}
		}, map[string]string{signatureField: "1122", relayerField: relayerText, relayerSignatureField: "5566"}, []string{guardianField, guardianSignatureField}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			report := base
			tc.apply(&report)
			displayed := proc.getFieldGettersForTx(&txcache.WrappedTransaction{Tx: &report, TxHash: []byte("report")}, transaction.TxTypeNormal)
			require.Equal(t, senderText, displayed[senderField])
			require.Equal(t, receiverText, displayed[receiverField])
			require.Equal(t, "17", displayed[valueField])
			for key, want := range tc.want {
				require.Equal(t, want, displayed[key])
			}
			for _, key := range tc.omit {
				require.NotContains(t, displayed, key)
			}
		})
	}
}
