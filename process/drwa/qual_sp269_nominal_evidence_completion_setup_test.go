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
func TestQualSP269NominalS1FullRecordObservations(t *testing.T) {
	for _, seed := range []int64{42} {
		t.Run(fmt.Sprintf("seed-%d", seed), func(t *testing.T) {
			rng := rand.New(rand.NewSource(seed))
			for _, outcome := range []string{"settled", "refunded"} {
				w, effects, host := valueCompletionWorld(t, "ESDTTransfer", outcome)
				observe := func(done bool, step int) {
					t.Helper()
					funding, err := w.funding.Read("ESDTTransfer", host.identity.effect)
					require.NoError(t, err)
					require.Equal(t, sp279Old, funding.Price)
					count, effectRoot, err := effects.Read(host.identity.token)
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
					require.EqualValues(t, 1, funding.Legs)
					require.Zero(t, funding.Redrives)
					require.Equal(t, done, funding.HasOutcome(0))
					t.Logf("S1 seed=%d outcome_supplier=%s observation=%d class=%s token=%x effect=%x commitment=%x open=%t count=%d effect_root=%x price=%+v pricing_id=%x phase=%d outcomes=%x redrives=%d result=%x account_root=%x journal=%d authority=TEST_ONLY principal=not-supplied",
						seed, outcome, step, host.identity.class, host.identity.token, host.identity.effect, host.identity.commitment, open, count, effectRoot, funding.Price, funding.Identity, funding.Phase, funding.Outcomes, funding.Redrives, result, w.root(), w.store.JournalLen())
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
func TestQualSP269NominalS5FullRecordObservations(t *testing.T) {
	for _, seed := range []int64{42} {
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
				store := x.f.x.f.store
				root, err := store.RootHash()
				require.NoError(t, err)
				t.Logf("S5 seed=%d observation=%d lifecycle=%s lifecycle_record=%x ceb=%x root=%x journal=%d authority=TEST_ONLY supplied_admin_ready=%t supplied_supply_ready=%t supplied_tracking_ready=%t supplied_plane=%s supplied_token_head=%t",
					seed, step, want, x.lrc(t), x.f.hash, root, store.JournalLen(), x.h.admin, x.h.supply, x.h.tracking, x.h.plane, x.h.tokenHead)
				for _, name := range []string{"READY", "SEALED", "QUIESCENCE"} {
					tr := x.transitions[name]
					key, binding, err := x.s.phases.encode(tr)
					require.NoError(t, err)
					progress, err := x.s.phases.load(key, binding, 3)
					require.NoError(t, err)
					require.Equal(t, "COMPLETE", progress.status)
					require.Equal(t, []byte{7}, progress.bitmap)
					t.Logf("S5 phase=%s target=%x action=%x digest=%x binding=%x status=%s mask=%x acks=%x commitment=%x authority=TEST_ONLY", name, tr.target, tr.action, tr.digest, binding, progress.status, progress.bitmap, progress.acks, progress.commitment)
				}
			}
		})
	}
}
