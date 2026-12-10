package drwa

import (
	"fmt"
	"math/big"
	"math/rand"
	"testing"

	"github.com/stretchr/testify/require"
)

// S8's nominal conservation relation, restricted to detached bookkeeping.
// Transfers below are abstract positive movements, not native requests.
// No admission, fee, actual position leaf/root or journal is supplied.
func TestQualSP269NominalS8PositionHistories(t *testing.T) {
	const initial, movements, fixtureWidth = 128, 128, 32
	for _, seed := range []int64{1, 17, 42, 101, 256, 2026, 4421, 8191} {
		t.Run(fmt.Sprintf("seed-%d", seed), func(t *testing.T) {
			rng := rand.New(rand.NewSource(seed))
			type movement struct{ from, amount int }
			history := make([]movement, 0, movements)
			expected := func(prefix int) [2]int {
				balances := [2]int{initial / 2, initial / 2}
				for _, m := range history[:prefix] {
					balances[m.from] -= m.amount
					balances[1-m.from] += m.amount
				}
				return balances
			}
			for len(history) < movements {
				q := expected(len(history))
				from := rng.Intn(2)
				if q[from] == 0 {
					from = 1 - from
				}
				amount := 1 + rng.Intn(q[from])
				history = append(history, movement{from, amount})
			}
			state := [2]*initializedPositionState{
				{quantity: big.NewInt(initial / 2)}, {quantity: big.NewInt(initial / 2)},
			}
			for i, m := range history {
				want := expected(i)
				for j := range state {
					require.Zero(t, state[j].quantity.Cmp(big.NewInt(int64(want[j]))))
				}
				next := [2]*big.Int{}
				for j := range state {
					var err error
					next[j], err = state[j].quantityAfter(j != m.from, big.NewInt(int64(m.amount)), fixtureWidth)
					require.NoError(t, err, "seed=%d prefix=%d history=%v", seed, i+1, history[:i+1])
					require.Zero(t, state[j].quantity.Cmp(big.NewInt(int64(want[j]))))
				}
				target := expected(i + 1)
				for j := range state {
					require.Zero(t, next[j].Cmp(big.NewInt(int64(target[j]))), "seed=%d prefix=%d history=%v", seed, i+1, history[:i+1])
					state[j] = &initializedPositionState{quantity: next[j]}
				}
				require.Zero(t, new(big.Int).Add(next[0], next[1]).Cmp(big.NewInt(initial)))
				t.Logf("S8 seed=%d observation=%d from=%d quantity=%d left=%s right=%s", seed, i+1, m.from, m.amount, next[0], next[1])
			}
		})
	}
}
