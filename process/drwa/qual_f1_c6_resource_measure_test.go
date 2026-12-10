package drwa

import (
	"testing"

	"github.com/stretchr/testify/require"
)

// The already established labelled holder fixture supplies prices; the
// native encoders, reserve checks, journal and work meter supply observations.
// Work counts are not gas tariffs, and no real payer or funds are asserted.
func TestQualF1C6HolderResourceObservation(t *testing.T) {
	for _, class := range []HolderDecisionClass{HolderEligibilityDecision, HolderFinancialCrimeDecision} {
		t.Run(string(class), func(t *testing.T) {
			var baseline sp237Work
			var baselineLengths []int
			for repetition := 0; repetition < 3; repetition++ {
				c := newClaudeHolderWorld(t, 0, true)
				req, _, ctx := c.prepare(class, c.w.holder)
				root, journal := qualSP224State(t, c.n.store)
				for _, tc := range []struct {
					name string
					set  func(bool)
				}{
					{"original resource unavailable", func(off bool) {
						c.originalResources.executionErr = nil
						if off {
							c.originalResources.executionErr = ErrHolderDecisionAdmission
						}
					}},
					{"success reserve unavailable", func(off bool) {
						c.originalResources.reserveErr = nil
						if off {
							c.originalResources.reserveErr = ErrHolderDecisionAdmission
						}
					}},
					{"write reserve unavailable", func(off bool) { c.resources.unavailable = off }},
				} {
					tc.set(true)
					charges := 0
					draft, err := c.stageAndComplete(req, claudeHolderSyntheticOriginal(c), func(uint64) error {
						charges++
						return nil
					})
					require.ErrorIs(t, err, ErrHolderDecisionAdmission, tc.name)
					require.Nil(t, draft, tc.name)
					require.Zero(t, charges, tc.name)
					after, afterJournal := qualSP224State(t, c.n.store)
					require.Equal(t, root, after, tc.name)
					require.Equal(t, journal, afterJournal, tc.name)
					tc.set(false)
				}

				meter, off := sp238Metered(c.n.store)
				var charged []uint64
				var draft *holderNativeSuccessDraft
				work := meter.measure(t, func() error {
					var err error
					draft, err = c.stageAndComplete(req, claudeHolderSyntheticOriginal(c), func(gas uint64) error {
						charged = append(charged, gas)
						return nil
					})
					return err
				})
				off()
				require.NotNil(t, draft)
				require.Len(t, c.resources.quoted, 1)
				quote := c.resources.quoted[0]
				require.Len(t, draft.items, 2)
				require.Len(t, quote.lengths, len(draft.items))
				require.Len(t, quote.costs, len(draft.items))
				var finalization uint64
				for i, item := range draft.items {
					require.Equal(t, len(c.pending(item.key)), quote.lengths[i])
					require.Equal(t, c.resources.gas, quote.costs[i])
					finalization += quote.costs[i]
				}
				require.Equal(t, finalization, quote.total)
				require.Equal(t, c.originalResources.executionGas, quote.originalExecutionGas)
				require.Equal(t, len(draft.key), quote.associationKeyBytes)
				require.Equal(t, len(draft.value), quote.associationValueBytes)
				require.Equal(t, []uint64{c.originalResources.executionGas + finalization}, charged)
				stored, err := c.n.imp.records.read(draft.key)
				require.NoError(t, err)
				require.Equal(t, draft.value, stored)
				require.Positive(t, work.Writes)
				if repetition == 0 {
					baseline = work
					baselineLengths = append([]int(nil), quote.lengths...)
				} else {
					require.Equal(t, baseline, work)
					require.Equal(t, baselineLengths, quote.lengths)
				}
				t.Logf("synthetic holder measurement repetition=%d work=%+v pending_lengths=%v association=%d/%d fixture_original=%d fixture_finalization=%d", repetition+1, work, quote.lengths, quote.associationKeyBytes, quote.associationValueBytes, quote.originalExecutionGas, quote.total)
				c.clock.End(ctx)
			}
		})
	}
}

// Reuse the native SP2-79 price reader and its labelled schedule. No store
// mutation is needed to observe the separation of destination work and reserve.
func TestQualF1C6CarrierReserveObservation(t *testing.T) {
	const class = ActivationStateCarrierClass
	w := sp279World_(t, sp223Ample(), map[string]CarrierPrice{class: sp279Old})
	root, journal := w.root(), w.store.JournalLen()
	wantLeg := sp279Leg(sp279Old)
	wantTotal := sp279Total(sp279Old, 1)
	meter, off := sp238Metered(w.store)
	defer off()
	unchanged := func() {
		require.Equal(t, root, w.root())
		require.Equal(t, journal, w.store.JournalLen())
	}
	for repetition := 0; repetition < 3; repetition++ {
		work := meter.measure(t, func() error {
			quote, err := w.funding.quoteActiveCarrier(class, 1, wantTotal)
			require.NoError(t, err)
			require.Equal(t, sp279Old, quote.price)
			require.Equal(t, wantLeg, quote.legGas)
			require.Equal(t, wantTotal, quote.total)
			require.Zero(t, quote.remaining)
			remaining, err := CarrierDestinationGas(quote.legGas, quote.price.Destination, quote.price.Destination)
			require.NoError(t, err)
			require.Equal(t, max(sp279Old.Success, sp279Old.Refund)+sp279Old.Completion, remaining)
			return nil
		})
		require.Equal(t, sp237Work{}, work)
		unchanged()
		quote, err := w.funding.quoteActiveCarrier(class, 1, wantTotal-1)
		require.ErrorIs(t, err, ErrCarrierUnderfunded)
		require.Equal(t, activeCarrierQuote{}, quote)
		unchanged()
		w.notifier.change(sp279Schedule(nil))
		quote, err = w.funding.quoteActiveCarrier(class, 1, wantTotal)
		require.ErrorIs(t, err, ErrCarrierFunding)
		require.Equal(t, activeCarrierQuote{}, quote)
		unchanged()
		w.notifier.change(sp279Schedule(map[string]CarrierPrice{class: sp279Old}))
		quote, err = w.funding.quoteActiveCarrier(class, 1, wantTotal)
		require.NoError(t, err)
		require.Equal(t, wantTotal, quote.total)
		unchanged()
		t.Logf("synthetic carrier measurement repetition=%d work=%+v fixture_total=%d fixture_leg=%d", repetition+1, work, wantTotal, wantLeg)
	}
}
