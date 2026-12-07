package drwa

import (
	"testing"

	"github.com/stretchr/testify/require"
)

// Positive receiving-stage observation contract, with a test-scoped supplier
// of the four independent facts. The stored snapshots are not a funded
// return or a claim of canonical finality for a live transaction.
func TestQualR50SP280ZeroRefundReturnReadback(t *testing.T) {
	w := sp279Default(t)
	r := sp280Initial(w)
	writeRead := func(want SourceReceipt) {
		t.Helper()
		require.NoError(t, sp280Write(t, w, want))
		w.restart()
		writer, _ := sp280Receipt(t, w)
		got, err := writer.readLocal(want.OriginalHash)
		require.NoError(t, err)
		require.Equal(t, want, *got)
	}
	writeRead(r)
	r.Outcome = SourceReceiptReturned
	r.Updated.Nonce++
	r.Updated.Round++
	writeRead(r)
	// Known zero refund is different from an unknown refund; neither is
	// evidence that the source is completed.
	r.RefundKnown = true
	r.Updated.Nonce++
	r.Updated.Round++
	writeRead(r)
	r.GasFinal, r.ChargedGas = true, 117
	r.Updated.Nonce++
	r.Updated.Round++
	writeRead(r)
	r.Completed = true
	r.Updated.Nonce++
	r.Updated.Round++
	writeRead(r)
	require.Zero(t, r.RefundedGas)
	require.True(t, r.Completed && r.GasFinal && r.RefundKnown)
	require.Equal(t, SourceReceiptReturned, r.Outcome)
}
