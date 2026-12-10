package drwa

import (
	"fmt"
	"math/big"
	"math/rand"
	"testing"

	"github.com/stretchr/testify/require"
)

// S14, retained expected model lines 97-100: detached numeric projection
// only. Both terminal profiles keep cumulative issuance; the burn specimen
// reaches canonical-zero arithmetic, whereas preserve observes its frozen
// positive (or zero) positions. No claim of canonical proof, legal claims,
// burn execution, terminal programme admission, or actual seal.
func TestQualSP269NominalS14TerminalNumericHistories(t *testing.T) {
	const width = 32 // test specimen, not selected native resource ceiling
	for _, seed := range []int64{1, 17, 42, 101, 256, 2026, 4421, 8191} {
		t.Run(fmt.Sprintf("seed-%d", seed), func(t *testing.T) {
			rng := rand.New(rand.NewSource(seed))
			burnProgramme := fmt.Sprintf("synthetic-sp2-03-programme-%d", []int{1, 3, 5}[rng.Intn(3)])
			preserveProgramme := fmt.Sprintf("synthetic-sp2-03-programme-%d", []int{2, 4, 6}[rng.Intn(3)])
			burnProfile, err := syntheticTerminalDesignFor(burnProgramme)
			require.NoError(t, err)
			require.Equal(t, "burn-and-retire", burnProfile.closure)
			require.True(t, burnProfile.requireZeroLiveSupply)
			initial := int64(48 + rng.Intn(81))
			issued := initial + int64(rng.Intn(25))
			// A detached specimen with existing issuance and live supply.
			actual := &supplyAccounting{cumulativeIssued: big.NewInt(issued), liveSupply: big.NewInt(initial), nextSupplyNonce: 7}
			burned := int64(0)
			for i := 0; burned < initial; i++ {
				upper := min(int64(7), initial-burned)
				units := 1 + rng.Int63n(upper)
				before := actual
				next, err := before.advance(uint64(7+i), false, big.NewInt(units), big.NewInt(issued), width)
				require.NoError(t, err, "seed=%d prefix=%d", seed, i+1)
				require.Zero(t, before.liveSupply.Cmp(big.NewInt(initial-burned)))
				require.Zero(t, before.cumulativeIssued.Cmp(big.NewInt(issued)))
				burned += units
				require.Zero(t, next.liveSupply.Cmp(big.NewInt(initial-burned)))
				require.Zero(t, next.cumulativeIssued.Cmp(big.NewInt(issued)))
				require.Equal(t, uint64(8+i), next.nextSupplyNonce)
				actual = next
				t.Logf("S14 seed=%d profile=burn observation=%d issued=%d live=%d", seed, i+1, issued, initial-burned)
			}
			require.Zero(t, actual.liveSupply.Sign())
			// Independent preserve specimens: model allows either positive
			// or zero aggregate supply and positions are frozen, not rebuilt.
			for _, preserveTotal := range []int64{0, initial} {
				first := rng.Int63n(preserveTotal + 1)
				second := rng.Int63n(preserveTotal - first + 1)
				split := [3]int64{first, second, preserveTotal - first - second}
				// Start with independently supplied already-frozen quantities.
				positions := [3]*initializedPositionState{
					{quantity: big.NewInt(split[0])},
					{quantity: big.NewInt(split[1])},
					{quantity: big.NewInt(split[2])},
				}
				for step := 1; step <= 12; step++ {
					profile, err := syntheticTerminalDesignFor(preserveProgramme)
					require.NoError(t, err)
					require.Equal(t, "preserve-and-close", profile.closure)
					require.True(t, profile.trackPositions)
					require.False(t, profile.requireZeroLiveSupply)
					total := new(big.Int)
					for _, j := range rng.Perm(3) {
						// Observation only: no terminal movement or record update.
						require.Zero(t, positions[j].quantity.Cmp(big.NewInt(split[j])))
						total.Add(total, positions[j].quantity)
					}
					require.Zero(t, total.Cmp(big.NewInt(preserveTotal)))
					t.Logf("S14 seed=%d profile=preserve total=%d observation=%d aggregate=%s", seed, preserveTotal, step, total)
				}
			}
		})
	}
}
