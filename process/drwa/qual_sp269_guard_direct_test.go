package drwa

import (
	"bytes"
	"testing"

	"github.com/stretchr/testify/require"
)

// SP2-69 direct guard cases for the mutants the stateful campaigns could not
// distinguish (L2, L3, E3). Each presents exactly the input the guard exists
// for. The lifecycle cases prove the owner refuses BEFORE any phase receipt
// or owning-predicate host is consulted, so the refusal does not depend on a
// synthetic host that happens to refuse the same input.

func sp269AssertSetupUntouched(t *testing.T, x *qualSetupLifecycleFixture, before []byte, err error) {
	t.Helper()
	require.ErrorIs(t, err, errSetupLifecycle)
	require.Nil(t, x.lastOutput)
	require.Equal(t, before, x.lrc(t), "the lifecycle record is unchanged")
	require.Zero(t, x.h.calls, "no owning-predicate host call")
	require.Zero(t, x.h.reserves, "no reservation")
	require.Empty(t, qualActivationValue(t, x.f.x.f.store, []byte("fixture/setup-transition-budget")))
}

// L2 (setupLifecycle.go:169): the same completed phase receipt presented twice.
func TestQualSP269SetupDuplicatePhaseBindingRefused(t *testing.T) {
	x := qualSetupLifecycleNew(t)
	require.NoError(t, x.advance("SETUP_SEALED", "READY"))
	x.h.calls, x.h.reserves = 0, 0
	qualRecordPut(t, x.f.x.f.store, []byte("fixture/setup-transition-budget"), nil)
	before := bytes.Clone(x.lrc(t))
	sp269AssertSetupUntouched(t, x, before, x.advance("OPEN", "SEALED", "SEALED"))
	sp269AssertSetupUntouched(t, x, before, x.advance("OPEN", "QUIESCENCE", "QUIESCENCE"))
}

// L3 (setupLifecycle.go:141): one receipt more than the transition requires.
func TestQualSP269SetupExtraPhaseReceiptRefused(t *testing.T) {
	x := qualSetupLifecycleNew(t)
	before := bytes.Clone(x.lrc(t))
	x.ph.transitionCalls = 0
	sp269AssertSetupUntouched(t, x, before, x.advance("SETUP_SEALED", "READY", "SEALED"))
	require.Zero(t, x.ph.transitionCalls, "refused before any phase receipt is read")
	require.NoError(t, x.advance("SETUP_SEALED", "READY"))
	x.h.calls, x.h.reserves, x.ph.transitionCalls = 0, 0, 0
	qualRecordPut(t, x.f.x.f.store, []byte("fixture/setup-transition-budget"), nil)
	before = bytes.Clone(x.lrc(t))
	sp269AssertSetupUntouched(t, x, before, x.advance("OPEN", "SEALED", "QUIESCENCE", "READY"))
	require.Zero(t, x.ph.transitionCalls, "refused before any phase receipt is read")
}

// E3 (pendingFinalRecords.go applyPromotion): an exact final replay presented
// to the promotion owner succeeds without a write and is never observed again.
func TestQualSP269ExactFinalReplayNotObservedAgain(t *testing.T) {
	f := newPendingFinalTestFixture(t, 2)
	require.NoError(t, f.promote())
	require.Equal(t, 2, f.host.observed)
	after := f.snapshot(t)
	outputs := len(f.owner.outputs)
	for i, item := range f.items {
		require.NoError(t, f.r.promoteResult([]pendingFinalPromotion{item}, [][]byte{f.commitments[i]}, 1, len(f.encoded[i])+len(item.evidence)))
	}
	require.NoError(t, f.promote())
	require.Equal(t, after, f.snapshot(t), "a replay writes nothing")
	require.Equal(t, 2, f.host.observed, "a replay is not observed again")
	require.Len(t, f.owner.outputs, outputs, "a replay releases no output")
	require.Nil(t, f.owner.failure)
}
