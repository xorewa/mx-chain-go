package drwa

import (
	"testing"

	"github.com/stretchr/testify/require"
)

// Measure the existing native arithmetic with the retained SP2-79 UNIT
// schedule. This is not a holder tariff, a paying transaction, or a reserve
// supplier for the holder writer.
func TestQualR24C6CarrierResourceQuote(t *testing.T) {
	w := sp279Default(t)
	for _, legs := range []uint32{1, 3} {
		before, journal := qualSP224State(t, w.store)
		unchanged := func() {
			t.Helper()
			after, at := qualSP224State(t, w.store)
			require.Equal(t, before, after)
			require.Equal(t, journal, at)
		}
		want := sp279Total(sp279Old, legs)
		observed, err := w.funding.quoteActiveCarrier("A", legs, want)
		require.NoError(t, err)
		require.Equal(t, sp279Old, observed.price)
		require.Equal(t, sp279Leg(sp279Old), observed.legGas)
		require.Equal(t, want, observed.total)
		require.Zero(t, observed.remaining)
		_, err = w.funding.quoteActiveCarrier("A", legs, want-1)
		require.ErrorIs(t, err, ErrCarrierUnderfunded)
		unchanged()
		work := observed.price.Destination
		remaining, err := CarrierDestinationGas(work, work, work)
		require.NoError(t, err)
		require.Zero(t, remaining)
		remaining, err = CarrierDestinationGas(work-1, work, work)
		require.ErrorIs(t, err, ErrCarrierUnderfunded)
		require.Zero(t, remaining)
		unchanged()
		remaining, err = CarrierDestinationGas(work, work, work+1)
		require.ErrorIs(t, err, ErrCarrierUnderfunded)
		require.Zero(t, remaining)
		unchanged()
		t.Logf("C6_CARRIER_FIXTURE legs=%d source=%d destination=%d success=%d refund=%d completion=%d reserve=%d",
			legs, observed.price.Source, work, observed.price.Success, observed.price.Refund, observed.price.Completion, observed.total)
		// A missing current tariff is not a zero tariff. Restore the
		// identical fixture for the next measurement.
		w.notifier.change(sp279Schedule(map[string]CarrierPrice{"B": sp279Old}))
		_, err = w.funding.quoteActiveCarrier("A", legs, want)
		require.ErrorIs(t, err, ErrCarrierFunding)
		unchanged()
		w.notifier.change(sp279Schedule(map[string]CarrierPrice{"A": sp279Old, "B": sp279Old}))
		actual, err := w.funding.quoteActiveCarrier("A", legs, want)
		require.NoError(t, err)
		require.Equal(t, observed, actual)
		unchanged()
	}
}
