package drwa

import (
	"fmt"
	"math/rand"
	"testing"

	"github.com/stretchr/testify/require"
)

// Positive S1 projection: observe the existing completed/pending model through
// seeded read/reopen schedules; a single lawful completion supplied by the
// existing component fixture. No new receipt or proof source.
func TestQualSP269NominalS1CompletionObservations(t *testing.T) {
	for _, seed := range []int64{1, 17, 42, 101} {
		t.Run(fmt.Sprintf("seed-%d", seed), func(t *testing.T) {
			rng := rand.New(rand.NewSource(seed))
			for _, outcome := range []string{"settled", "refunded"} {
				w, effects, host := valueCompletionWorld(t, "ESDTTransfer", outcome)
				observe := func(done bool, step int) {
					t.Helper()
					funding, err := w.funding.Read("ESDTTransfer", host.identity.effect)
					require.NoError(t, err)
					require.Equal(t, sp279Old, funding.Price)
					count, _, err := effects.Read(host.identity.token)
					require.NoError(t, err)
					result, err := host.read(fixtureResultKey)
					require.NoError(t, err)
					open, err := host.Open(host.identity)
					require.NoError(t, err)
					require.Equal(t, !done, open)
					if done {
						require.Equal(t, CarrierTerminal, funding.Phase)
						require.Zero(t, count)
						require.Equal(t, host.canonical, result)
					} else {
						require.Equal(t, CarrierOpen, funding.Phase)
						require.EqualValues(t, 1, count)
						require.Empty(t, result)
					}
					t.Logf("S1 seed=%d outcome=%s observation=%d open=%t count=%d phase=%v", seed, outcome, step, open, count, funding.Phase)
				}
				completion := 4 + rng.Intn(8)
				observe(false, 0)
				for step := 1; step <= 16; step++ {
					if step == completion {
						require.NoError(t, runValueCompletion(t, w, effects, host, host.identity, host.canonical, sp279Old.Completion))
					} else if rng.Intn(2) == 0 {
						w.restart()
					}
					observe(step >= completion, step)
				}
			}
		})
	}
}

// Positive S5 lifecycle observation: the existing model's two lawful
// transitions; prerequisites are the original labelled component supplier.
func TestQualSP269NominalS5LifecycleObservations(t *testing.T) {
	for _, seed := range []int64{1, 17, 42, 101, 256, 2026} {
		t.Run(fmt.Sprintf("seed-%d", seed), func(t *testing.T) {
			rng := rand.New(rand.NewSource(seed))
			x := qualSetupLifecycleWithPendingReady(t, false)
			t.Cleanup(x.f.x.f.end)
			sealAt := 2 + rng.Intn(4)
			openAt := sealAt + 2 + rng.Intn(4)
			for step := 0; step <= 12; step++ {
				switch step {
				case sealAt:
					require.NoError(t, sp217SetupProduct(x, sp217SetupAction{"SETUP_SEALED", true}))
				case openAt:
					require.NoError(t, sp217SetupProduct(x, sp217SetupAction{"OPEN", true}))
				}
				want := "SETUP"
				if step >= sealAt {
					want = "SETUP_SEALED"
				}
				if step >= openAt {
					want = "OPEN"
				}
				require.Equal(t, qualRecordFrame([]byte("TOKEN-abcdef"), qualA38U64(1), []byte(want)), x.lrc(t))
				t.Logf("S5 seed=%d observation=%d lifecycle=%s", seed, step, want)
			}
		})
	}
}
