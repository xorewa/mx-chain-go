package drwa

import (
	"fmt"
	"math/big"
	"math/rand"
	"testing"

	"github.com/stretchr/testify/require"
)

// TestQualSP269NominalSupplyHistories extends the retained S7 nominal arithmetic
// oracle from shallow paths to long, reproducible histories. These are lawful
// detached bookkeeping specimens, not native supply operations or programme
// values. Scope: S7 issued/live/nonce arithmetic and predecessor preservation.
func TestQualSP269NominalSupplyHistories(t *testing.T) {
	const steps, maxMovement, fixtureCap, fixtureWidth = 256, 16, 4096, 32
	type movement struct {
		increase bool
		units    int64
	}
	seeds := []int64{1, 17, 42, 101, 256, 2026, 4421, 8191, 271828, 314159, 65537, 104729}
	// Compute expected values independently by folding the chronological
	// movement history, rather than reading any field of the implementation.
	totals := func(history []movement) (issued, live int64) {
		var redeemed int64
		for _, m := range history {
			if m.increase {
				issued += m.units
			} else {
				redeemed += m.units
			}
		}
		return issued, issued - redeemed
	}

	for _, seed := range seeds {
		t.Run(fmt.Sprintf("seed-%d", seed), func(t *testing.T) {
			rng := rand.New(rand.NewSource(seed))
			history := make([]movement, 0, steps)
			// Generate only lawful nominal arithmetic histories before calling
			// the detached component. The cap can accommodate every planned
			// movement; this test does not qualify resource/authority gates.
			for len(history) < steps {
				_, live := totals(history)
				increase := live == 0 || rng.Intn(2) == 0
				upper := int64(maxMovement)
				if !increase && live < upper {
					upper = live
				}
				history = append(history, movement{increase, rng.Int63n(upper) + 1})
			}
			actual := newSupplyAccounting()
			assertPrefix := func(state *supplyAccounting, count int) {
				t.Helper()
				issued, live := totals(history[:count])
				require.NotNil(t, state, "seed=%d prefix=%d", seed, count)
				require.NotNil(t, state.cumulativeIssued)
				require.NotNil(t, state.liveSupply)
				require.Zero(t, state.cumulativeIssued.Cmp(big.NewInt(issued)), "seed=%d prefix=%d issued observed=%s expected=%d history=%v", seed, count, state.cumulativeIssued, issued, history[:count])
				require.Zero(t, state.liveSupply.Cmp(big.NewInt(live)), "seed=%d prefix=%d live observed=%s expected=%d history=%v", seed, count, state.liveSupply, live, history[:count])
				require.Equal(t, uint64(count), state.nextSupplyNonce, "seed=%d prefix=%d history=%v", seed, count, history[:count])
			}
			assertPrefix(actual, 0)
			for i, m := range history {
				before := actual
				next, err := before.advance(uint64(i), m.increase, big.NewInt(m.units), big.NewInt(fixtureCap), fixtureWidth)
				require.NoError(t, err, "seed=%d prefix=%d history=%v", seed, i+1, history[:i+1])
				assertPrefix(before, i)
				assertPrefix(next, i+1)
				t.Logf("seed=%d prefix=%d increase=%t units=%d observed-issued=%s observed-live=%s observed-nonce=%d",
					seed, i+1, m.increase, m.units, next.cumulativeIssued.String(), next.liveSupply.String(), next.nextSupplyNonce)
				actual = next
			}
			issued, live := totals(history)
			t.Logf("synthetic seed=%d transitions=%d issued=%d live=%d nonce=%d", seed, steps, issued, live, steps)
		})
	}
}
