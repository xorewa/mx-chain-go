package processing

import (
	"math/big"
	"testing"

	"github.com/multiversx/mx-chain-core-go/data"
	"github.com/multiversx/mx-chain-core-go/data/receipt"
	"github.com/multiversx/mx-chain-core-go/data/transaction"
	"github.com/stretchr/testify/require"
)

// Ordinary already-created report metadata stays associated with its
// original identifiers and ordering during factory interface adaptation.
func TestQualSP218Z4Pin993aOrdinaryFactoryReportReadback(t *testing.T) {
	first := &receipt.Receipt{Value: big.NewInt(12), TxHash: []byte("first record"), Data: []byte("first label")}
	second := &receipt.Receipt{Value: big.NewInt(34), TxHash: []byte("second record"), Data: []byte("second label")}
	source := map[string]*receipt.Receipt{"receipt one": first, "receipt two": second}
	got := wrapReceipts(source)
	require.Equal(t, map[string]data.TransactionHandler{"receipt one": first, "receipt two": second}, got)
	require.Same(t, first, got["receipt one"])
	require.Same(t, second, got["receipt two"])
	require.Empty(t, wrapReceipts(nil))

	firstLog := &transaction.Log{Address: []byte("ordinary report one")}
	secondLog := &transaction.Log{Address: []byte("ordinary report two")}
	logs := []*transaction.LogData{{Log: firstLog, TxHash: "first record"}, {Log: secondLog, TxHash: "second record"}}
	displayed := wrapLogs(logs)
	require.Len(t, displayed, 2)
	require.Equal(t, "first record", displayed[0].GetTxHash())
	require.Equal(t, "second record", displayed[1].GetTxHash())
	require.Same(t, firstLog, displayed[0].GetLogHandler())
	require.Same(t, secondLog, displayed[1].GetLogHandler())
	require.Empty(t, wrapLogs(nil))
}
