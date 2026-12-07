package drwa

import (
	"testing"

	"github.com/stretchr/testify/require"
)

// The actual two early carrier classes use different completion payers
// (owner decision 29.2 A). Test-scoped prices and native store fixtures only;
// no proposed tariff, selected payer or new native ingress.
func TestQualSP279EarlyClassFundingInterface(t *testing.T) {
	const legs uint32 = 3
	old := CarrierPrice{Source: 100, Destination: 20, Success: 4, Refund: 7, Completion: 9}
	next := CarrierPrice{Source: 200, Destination: 30, Success: 8, Refund: 2, Completion: 15}
	w := sp279World_(t, sp223Ample(), map[string]CarrierPrice{
		RegistryDeltaCarrierClass: old, AdminEffectCarrierClass: old,
	})
	// Independent arithmetic: registry sends 20+7+9, admin sends 20+7
	// and its separately funded presenter supplies the completion.
	for _, tc := range []struct {
		class      string
		leg, total uint64
	}{
		{RegistryDeltaCarrierClass, 36, 208},
		{AdminEffectCarrierClass, 27, 181},
	} {
		effect := []byte("early fixture " + tc.class)
		quote, err := w.funding.Quote(tc.class, legs)
		require.NoError(t, err)
		require.Equal(t, tc.total, quote)
		r, err := w.funding.Accept(tc.class, effect, legs, tc.total+11)
		require.NoError(t, err)
		require.Equal(t, tc.leg, r.LegGas)
		require.Equal(t, tc.total, r.Total)
		require.Equal(t, uint64(11), r.Remaining)
		require.Equal(t, old, r.Price)
	}
	w.notifier.change(sp279Schedule(map[string]CarrierPrice{
		RegistryDeltaCarrierClass: next, AdminEffectCarrierClass: next,
	}))
	w.restart()
	for _, tc := range []struct {
		class    string
		newQuote uint64
	}{
		{RegistryDeltaCarrierClass, 359},
		{AdminEffectCarrierClass, 314},
	} {
		effect := []byte("early fixture " + tc.class)
		quote, err := w.funding.Quote(tc.class, legs)
		require.NoError(t, err)
		require.Equal(t, tc.newQuote, quote)
		retained, err := w.funding.Read(tc.class, effect)
		require.NoError(t, err)
		require.Equal(t, old, retained.Price)
		require.Equal(t, CarrierOpen, retained.Phase)
		for leg := uint32(0); leg < legs; leg++ {
			applied, err := w.funding.Outcome(tc.class, effect, leg, 12)
			require.NoError(t, err)
			require.Equal(t, CarrierOutcomeResult{Applied: true, Terminal: leg == 2, Completion: 9, Remaining: 3}, applied)
		}
		terminal, err := w.funding.Read(tc.class, effect)
		require.NoError(t, err)
		require.Equal(t, CarrierTerminal, terminal.Phase)
		require.Equal(t, retained.Identity, terminal.Identity)
	}
}
