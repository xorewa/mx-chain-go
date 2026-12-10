package drwa

import (
	"fmt"
	"math/rand"
	"testing"

	"github.com/stretchr/testify/require"
)

// S10 and S12: observations only. These snapshots are test-scoped values
// in the order specified by the expected models (S10 lines 68-80; S12 lines
// 63-75). They are not evidence, installed records or input to any writer.
// The projection is the selected epoch/hash, not admission or convergence.
func TestQualSP269NominalS10FixedTargetReads(t *testing.T) {
	type observation struct {
		phase, outcome string
		expectedEpoch  uint64
	}
	order := []observation{
		{"CLOSING", "", 1}, {"CLOSED", "", 1}, {"DRAINED", "", 1},
		{"PREPARED", "", 1}, {"ADMIN_DRAINED", "", 1}, {"READY", "", 1},
		{"CURRENT", "", 2}, {"EXECUTED", "EXECUTED", 2},
	}
	for _, seed := range []int64{1, 17, 42, 101} {
		t.Run(fmt.Sprintf("seed-%d", seed), func(t *testing.T) {
			rng := rand.New(rand.NewSource(seed))
			step := 0
			for _, o := range order {
				h := requalificationHead{phase: o.phase, outcome: o.outcome,
					sourceEpoch: 1, targetEpoch: 2, sourceHash: []byte("source"), targetHash: []byte("target")}
				expectedName := map[uint64]string{1: "source", 2: "target"}[o.expectedEpoch]
				for n := 1 + rng.Intn(4); n > 0; n-- {
					epoch, hash := h.current()
					require.Equal(t, o.expectedEpoch, epoch)
					require.Equal(t, expectedName, string(hash))
					step++
					t.Logf("S10 seed=%d observation=%d phase=%s epoch=%d", seed, step, o.phase, epoch)
				}
			}
		})
	}
}

func TestQualSP269NominalS12FixedTargetReads(t *testing.T) {
	order := []struct {
		phase         string
		expectedEpoch uint64
	}{
		{"FENCED", 1}, {"CLOSED", 1}, {"DRAINED", 1}, {"PREPARED", 1}, {"READY", 1},
		{"CURRENT", 2}, {"CONVERGED", 2}, {"CLEARING", 2}, {"EXECUTED", 2},
	}
	for _, seed := range []int64{1, 17, 42, 101} {
		t.Run(fmt.Sprintf("seed-%d", seed), func(t *testing.T) {
			rng := rand.New(rand.NewSource(seed))
			step := 0
			for _, o := range order {
				h := recoveryHead{phase: o.phase, sourceEpoch: 1, targetEpoch: 2,
					sourceHash: []byte("source"), targetHash: []byte("target")}
				expectedName := map[uint64]string{1: "source", 2: "target"}[o.expectedEpoch]
				for n := 1 + rng.Intn(4); n > 0; n-- {
					epoch, hash := h.current()
					require.Equal(t, o.expectedEpoch, epoch)
					require.Equal(t, expectedName, string(hash))
					step++
					t.Logf("S12 seed=%d observation=%d phase=%s epoch=%d", seed, step, o.phase, epoch)
				}
			}
		})
	}
}
