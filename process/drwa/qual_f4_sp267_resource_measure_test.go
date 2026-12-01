package drwa

import (
	"encoding/binary"
	"fmt"
	"testing"

	"github.com/stretchr/testify/require"
)

// Measure the existing funding owner independently of admission of the six
// carrier families. Prices are the unchanged SP2-79 test schedule, not
// proposed gas prices for the production profile.
func TestQualF4SP267CarrierFundingWorkAndRetention(t *testing.T) {
	for _, class := range []string{ActivationStateCarrierClass, AdminEffectCarrierClass,
		BootstrapStateCarrierClass, LifecycleSealCarrierClass, RegistryDeltaCarrierClass, SetupPhaseCarrierClass} {
		for _, legs := range []uint32{1, 3} {
			t.Run(fmt.Sprintf("%s/%d", class, legs), func(t *testing.T) {
				w := sp279World_(t, sp223Ample(), map[string]CarrierPrice{class: sp279Old})
				meter, off := sp238Metered(w.store)
				defer off()
				effect := []byte("resource-measure")
				budget := func() (uint64, uint64) {
					raw := qualRegistryValue(t, w.store, sp223BudgetKey)
					require.Len(t, raw, 32)
					return binary.BigEndian.Uint64(raw), binary.BigEndian.Uint64(raw[8:])
				}
				beforeCount, beforeSize := budget()
				root, journal := w.root(), w.store.JournalLen()
				leg := sp279Leg(sp279Old)
				if class == AdminEffectCarrierClass {
					leg -= sp279Old.Completion
				}
				var quote uint64
				work := meter.measure(t, func() error {
					var err error
					quote, err = w.funding.Quote(class, legs)
					return err
				})
				require.Equal(t, sp279Old.Source+uint64(legs)*leg, quote)
				require.Zero(t, work.Writes)
				require.Equal(t, root, w.root())
				require.Equal(t, journal, w.store.JournalLen())
				t.Logf("F4_RESOURCE %s legs=%d quote=%d work=%+v", class, legs, quote, work)
				planned, err := w.funding.acceptWrite(class, effect, legs)
				require.NoError(t, err)
				accepted := meter.measure(t, func() error {
					res, err := w.funding.Accept(class, effect, legs, quote)
					require.NoError(t, err)
					require.Equal(t, quote, res.Total)
					require.Zero(t, res.Remaining)
					return nil
				})
				count, size := budget()
				require.Equal(t, beforeCount+1, count)
				require.Equal(t, beforeSize+uint64(len(planned.key)+len(planned.value)), size)
				t.Logf("F4_RESOURCE %s legs=%d accept=%+v retained_records=%d retained_bytes=%d", class, legs, accepted, count-beforeCount, size-beforeSize)
				redriveQuote := sp279Old.Source + leg
				redrive := meter.measure(t, func() error {
					res, err := w.funding.Redrive(class, effect, 0, redriveQuote)
					require.NoError(t, err)
					require.Equal(t, redriveQuote, res.Total)
					require.Zero(t, res.Remaining)
					return nil
				})
				afterCount, afterSize := budget()
				require.Equal(t, count, afterCount)
				t.Logf("F4_RESOURCE %s legs=%d redrive=%d work=%+v retained_before=%d retained_after=%d", class, legs, redriveQuote, redrive, size, afterSize)
				for i := uint32(0); i < legs; i++ {
					closed := meter.measure(t, func() error {
						outcome, err := w.funding.Outcome(class, effect, i, sp279Old.Completion)
						require.NoError(t, err)
						require.True(t, outcome.Applied)
						require.Equal(t, i == legs-1, outcome.Terminal)
						require.Zero(t, outcome.Remaining)
						return nil
					})
					finalCount, finalSize := budget()
					require.Equal(t, count, finalCount)
					t.Logf("F4_RESOURCE %s legs=%d outcome=%d work=%+v retained_bytes=%d", class, legs, i, closed, finalSize)
				}
				require.Equal(t, CarrierTerminal, w.state(class, string(effect)).Phase)
			})
		}
	}
}
