package drwa

import (
	"testing"

	"github.com/stretchr/testify/require"
)

// SYNTHETIC-TEST: the fixture's family owner has explicitly admitted these
// bindings. This proves only that the common host preserves cancellation and
// WIND_DOWN_SEALED identities across a crossing; it does not establish the
// missing native retirement or continuation authorization.
func TestQualX39SP223CancellationRetirementFamilyComposition(t *testing.T) {
	w := sp223New(t, sp223Ample())
	cancel := w.transition(ConvergenceFamilyContinuation, "cancellation-fence", 71, true)
	sealed := w.transition(ConvergenceFamilyRetirement, "WIND_DOWN_SEALED", 72, true)
	require.NoError(t, w.records.create(cancel))
	require.NoError(t, w.records.create(sealed))
	cancelAcks := sp223Acks(t, 11, w.binding(cancel))
	for _, ack := range cancelAcks {
		require.NoError(t, w.deliver(cancel, ack))
	}
	w.denied("cancellation ACK cannot seal retirement", func() error { return w.records.complete(sealed) })
	require.NoError(t, w.records.complete(cancel))
	sealedAcks := sp223Acks(t, 12, w.binding(sealed))
	for _, ack := range sealedAcks {
		require.NoError(t, w.deliver(sealed, ack))
	}
	require.NoError(t, w.records.complete(sealed))
	second := w.transition(ConvergenceFamilyContinuation, "cancellation-fence", 73, false)
	second.context.predecessor = cancel.context.predecessor
	w.admit(second)
	w.denied("a second cancellation from the consumed predecessor", func() error {
		return w.records.create(second)
	})
	for _, held := range []string{"PLANE", "RELEASE_PROFILE", "EMERGENCY_CROSSING"} {
		w.denied(held, func() error { return w.records.create(w.transition(held, "CROSSING", 74, true)) })
	}
}
