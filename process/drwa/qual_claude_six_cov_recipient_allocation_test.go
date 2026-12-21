package drwa

import (
	"math"
	"testing"

	"github.com/stretchr/testify/require"
)

// SYNTHETIC — localnet only; does not satisfy any authentic-source requirement (entry 296).
// The settlement allocation is computed only from a retained OPEN funding
// record whose four continuation prices are all non-zero and whose single
// leg fits uint64. A source and funding record that agree with each other on
// a zero or overflowing price still allocate nothing.
func TestQualClaudeSixRecipientSettlementAllocationRefusesUnusablePrices(t *testing.T) {
	allocate := func(t *testing.T, price *CarrierPrice) (nativeDirectFTRecipientAllocation, error) {
		t.Helper()
		w := newClaudeCovRecipientWorldPriced(t, true, price)
		effect := w.s.decoded(t)
		resources, err := NewNativeDirectFTRecipientResources(ArgsNativeDirectFTRecipientResources{
			Setup: w.owner.args.Setup, Funding: w.s.funding, Source: w.owner.args.Source,
			DataBytes: 512, BaselineBytes: 64})
		require.NoError(t, err)
		return resources.VerifyRecipientSettlementAllocation(w.w.setup.context, effect)
	}

	t.Run("default price allocates one leg", func(t *testing.T) {
		allocation, err := allocate(t, nil)
		require.NoError(t, err)
		require.EqualValues(t, sp279Old.Destination+sp279Old.Refund+sp279Old.Completion, allocation.carrierGas)
		require.EqualValues(t, sp279Old.Destination, allocation.destinationGas)
		require.EqualValues(t, sp279Old.Success+sp279Old.Completion, allocation.resultGas)
	})
	for name, edit := range map[string]func(*CarrierPrice){
		"zero destination": func(p *CarrierPrice) { p.Destination = 0 },
		"zero success":     func(p *CarrierPrice) { p.Success = 0 },
		"zero refund":      func(p *CarrierPrice) { p.Refund = 0 },
		"zero completion":  func(p *CarrierPrice) { p.Completion = 0 },
	} {
		t.Run(name, func(t *testing.T) {
			price := sp279Old
			edit(&price)
			allocation, err := allocate(t, &price)
			require.ErrorIs(t, err, errValueEffectCompletion)
			require.Zero(t, allocation)
		})
	}
	t.Run("leg overflows uint64", func(t *testing.T) {
		price := sp279Old
		price.Destination = math.MaxUint64 - price.Completion
		allocation, err := allocate(t, &price)
		require.ErrorIs(t, err, ErrCarrierUnderfunded)
		require.Zero(t, allocation)
	})
}
