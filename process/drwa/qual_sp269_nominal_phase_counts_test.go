package drwa

import (
	"bytes"
	"testing"

	"github.com/stretchr/testify/require"
)

// Nominal receipt observations only. This observer never supplies a result
// itself; the existing labelled fixture host still owns the complete
// transition verification and reservation.
type sp269NominalPhaseObserver struct {
	setupLifecycleHost
	observations [][]setupPhaseEvidence
}

func (o *sp269NominalPhaseObserver) VerifySetupTransition(context *HeaderTimeContext, view lifecycleReadView, next string,
	phases []setupPhaseEvidence, certificates []byte) error {
	snapshot := make([]setupPhaseEvidence, len(phases))
	for i, phase := range phases {
		snapshot[i] = setupPhaseEvidence{
			binding: bytes.Clone(phase.binding), commitment: bytes.Clone(phase.commitment),
		}
	}
	o.observations = append(o.observations, snapshot)
	return o.setupLifecycleHost.VerifySetupTransition(context, view, next, phases, certificates)
}

// TestQualSP269NominalSetupReceiptCounts checks the exact per-phase
// multiplicity on the two lawful setup transitions, using the retained
// S05 positive component supplier. No malformed phase request is generated.
func TestQualSP269NominalSetupReceiptCounts(t *testing.T) {
	x := qualSetupLifecycleNew(t)
	t.Cleanup(x.f.x.f.end)
	observer := &sp269NominalPhaseObserver{setupLifecycleHost: x.h}
	x.s.host = observer

	expect := func(target string, phases []string, total map[string]int) {
		t.Helper()
		want := make([]setupPhaseEvidence, len(phases))
		for i, name := range phases {
			fact := x.h.proofs[name]
			want[i] = setupPhaseEvidence{binding: bytes.Clone(fact.binding), commitment: bytes.Clone(fact.commitment)}
		}
		before, verifyBefore, reserveBefore := len(observer.observations), x.h.calls, x.h.reserves
		require.NoError(t, x.advance(target, phases...))
		// The established lifecycle contract verifies before and after
		// reservation (existing fixture asserts two calls per transition).
		// The receipt list is identical in both read observations, not two
		// independently counted phase receipts or two reservations.
		require.Len(t, observer.observations, before+2)
		require.Equal(t, verifyBefore+2, x.h.calls)
		require.Equal(t, reserveBefore+1, x.h.reserves)
		for _, observed := range observer.observations[before:] {
			require.Equal(t, want, observed)
		}
		count := map[string]int{"READY": 0, "SEALED": 0, "QUIESCENCE": 0}
		for i := 0; i < len(observer.observations); i += 2 {
			observation := observer.observations[i]
			for _, entry := range observation {
				for name, fixture := range x.h.proofs {
					if bytes.Equal(entry.binding, fixture.binding) && bytes.Equal(entry.commitment, fixture.commitment) {
						count[name]++
					}
				}
			}
		}
		require.Equal(t, total, count, "phase receipts observed at %s", target)
		require.Equal(t, qualRecordFrame([]byte("TOKEN-abcdef"), qualA38U64(1), []byte(target)), x.lrc(t))
		t.Logf("nominal target=%s phases=%v", target, count)
	}
	expect("SETUP_SEALED", []string{"READY"}, map[string]int{"READY": 1, "SEALED": 0, "QUIESCENCE": 0})
	expect("OPEN", []string{"SEALED", "QUIESCENCE"}, map[string]int{"READY": 1, "SEALED": 1, "QUIESCENCE": 1})
}
