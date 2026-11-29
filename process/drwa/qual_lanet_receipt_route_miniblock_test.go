package drwa

import (
	"testing"

	"github.com/stretchr/testify/require"
)

// Lane T measurement (DEFECTS 24a route ii), the consequence half. The first
// half (process/transaction/qual_lanet_receipt_route_test.go) measures that a
// metachain validator which saw an original's broadcast and then received it
// as the response to its own request pools it WITHOUT a native validation
// receipt. Here the destination miniblock carries the accepted registration as
// that validator holds it: the same signed original, no receipt in the pool,
// followed by the ordinary transaction. A control carries the receipt.
func TestQualLanetReceiptRouteMiniBlockWithoutReceipt(t *testing.T) {
	for _, withReceipt := range []bool{false, true} {
		name := map[bool]string{false: "pooled-without-receipt", true: "control-with-receipt"}[withReceipt]
		t.Run(name, func(t *testing.T) {
			b := lanetBlockBuild(t, func(b *lanetBlock) {
				w := b.bw.w
				e := lanetBlockEntry{"1 accepted registration", w.tx, w.receipt, w.hash}
				if !withReceipt {
					e.label = "1 accepted registration, pooled without receipt"
					e.receipt = nil
				}
				b.entries = append(b.entries, e)
			})
			snapshot := b.bw.w.store.JournalLen()
			first := b.run(t, 1)
			lanetBlockLog(t, name, first)
			require.NoError(t, b.bw.w.store.RevertToSnapshot(snapshot))
			second := b.run(t, 2)
			lanetBlockLog(t, name, second)
			for _, r := range []*lanetBlockResult{first, second} {
				// Lane T pinned here, as a MEASUREMENT of DEFECTS item 25, that
				// the original pooled without its receipt was the fatal class
				// (IsDRWA, index -1, the ordinary transaction not executed).
				// With construction C (owner decision 80, conditional) the
				// lease authenticates the original itself at execution: the
				// outcome is the same with the receipt and without it. Moved
				// by Lane E in the commit of the lease's consumer.
				require.Empty(t, r.Err, "attempt %d", r.Attempt)
				require.False(t, r.IsDRWA, "attempt %d", r.Attempt)
				require.Equal(t, 1, r.Index, "attempt %d", r.Attempt)
				require.Equal(t, "CONSUMED", r.IntentStatus, "attempt %d", r.Attempt)
				require.Equal(t, uint64(1), r.RegistryCount, "attempt %d", r.Attempt)
				require.Equal(t, "successor (transferOwnership executed)", r.AAAOwner, "attempt %d", r.Attempt)
			}
		})
	}
}
