package drwa

import (
	"testing"

	"github.com/stretchr/testify/require"
)

// A01 component evidence only: known zero is an independent observed fact,
// not a default from the outcome, and durable readback preserves each fact.
func TestQualPre10SP245ReceiptKeepsIndependentZeroFacts(t *testing.T) {
	for _, gasFirst := range []bool{false, true} {
		name := "refund_first"
		if gasFirst {
			name = "gas_first"
		}
		t.Run(name, func(t *testing.T) {
			w := sp279Default(t)
			r := sp280Initial(w)
			persist := func() {
				t.Helper()
				require.NoError(t, sp280Write(t, w, r))
				w.restart()
				reader, _ := sp280Receipt(t, w)
				got, err := reader.readLocal(r.OriginalHash)
				require.NoError(t, err)
				require.Equal(t, r, *got)
			}
			advance := func() {
				r.Updated.Nonce++
				r.Updated.Round++
			}
			persist()
			advance()
			if gasFirst {
				r.GasFinal = true
			} else {
				r.RefundKnown = true
			}
			persist()
			advance()
			r.Outcome = SourceReceiptReturned
			persist()
			advance()
			r.Completed = true
			persist()
			advance()
			r.GasFinal, r.RefundKnown = true, true
			persist()
			before := w.root()
			persist() // exact duplicate must not change durable state
			require.Equal(t, before, w.root())
		})
	}
}
