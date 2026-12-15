package drwa

import (
	"bytes"
	"encoding/binary"
	"errors"
	"fmt"
	"testing"

	"github.com/stretchr/testify/require"
)

// SP2-69 campaign C7: the setup / seal / OPEN lifecycle.
//
// Target: setupLifecycle.advanceOwned/advanceState (setupLifecycle.go) inside
// the native rollback owner, over the existing lifecycle fixture
// (qual_drwa_setup_lifecycle_test.go): real convergence phase records with
// their acknowledgements and durable parents, a real account store, synthetic
// owning-predicate host.
//
// Generated sequences request every target (including an unseal and an
// unknown one) with arbitrary, reordered, repeated or missing phase receipts,
// while the owning predicates (admin facts, supply, preserve tracking, plane,
// token emergency head), the authority verdict, the resource reservation and
// the durable phase parent change or fail between requests.
//
// Independent model (Part A lifecycle; the component contract): exactly two
// monotonic transitions exist, SETUP -> SETUP_SEALED on the completed READY
// phase with the admin facts, and SETUP_SEALED -> OPEN on the completed SEALED
// and QUIESCENCE phases, in that order, with every owning predicate (admin,
// supply, tracking, NORMAL plane, no active token emergency head); any
// refusal, authority or reservation failure leaves the record and every
// reservation write exactly as before; nothing ever returns to an earlier
// state.

func sp269RunSetupLifecycle(t *testing.T, stream []byte, stats sp269Stats) {
	s := &sp269Stream{data: stream}
	x := qualSetupLifecycleNew(t)
	state := "SETUP"
	reserved := false
	phaseNames := []string{"READY", "SEALED", "QUIESCENCE"}
	targets := []string{"SETUP_SEALED", "OPEN", "SETUP", "RETIRED"}
	trace := &sp269Trace{}
	budget := []byte("fixture/setup-transition-budget")
	for step := 0; !s.exhausted(); step++ {
		next := targets[s.intn(len(targets))]
		var phases []string
		switch s.intn(4) {
		case 0, 1: // the lawful receipts for the requested target
			if next == "OPEN" {
				phases = []string{"SEALED", "QUIESCENCE"}
			} else {
				phases = []string{"READY"}
			}
		default:
			for i := 0; i < s.intn(4); i++ {
				phases = append(phases, phaseNames[s.intn(len(phaseNames))])
			}
		}
		x.h.admin = s.intn(10) != 0
		x.h.supply = s.intn(10) != 0
		x.h.tracking = s.intn(10) != 0
		x.h.plane = "NORMAL"
		if s.intn(10) == 0 {
			x.h.plane = "FAIL_SAFE"
		}
		x.h.tokenHead = s.intn(10) == 0
		var verifyErr, reserveErr, parentErr error
		switch s.intn(12) {
		case 0:
			verifyErr = errors.New("injected authority refusal")
		case 1:
			reserveErr = errors.New("injected reservation failure")
		case 2:
			parentErr = errors.New("injected durable parent unavailable")
		}
		x.h.verifyError, x.h.reserveError, x.ph.parentError = verifyErr, reserveErr, parentErr

		lawful := false
		switch {
		case next == "SETUP_SEALED" && state == "SETUP":
			lawful = len(phases) == 1 && phases[0] == "READY" && x.h.admin
		case next == "OPEN" && state == "SETUP_SEALED":
			lawful = len(phases) == 2 && phases[0] == "SEALED" && phases[1] == "QUIESCENCE" &&
				x.h.admin && x.h.supply && x.h.tracking && x.h.plane == "NORMAL" && !x.h.tokenHead
		}
		want := lawful && verifyErr == nil && reserveErr == nil && parentErr == nil
		trace.add("%d %s -> %s phases %v admin %v supply %v tracking %v plane %s head %v faults %v/%v/%v -> %v",
			step, state, next, phases, x.h.admin, x.h.supply, x.h.tracking, x.h.plane, x.h.tokenHead,
			verifyErr != nil, reserveErr != nil, parentErr != nil, want)
		before := bytes.Clone(x.lrc(t))
		err := x.advance(next, phases...)
		stats.add(fmt.Sprintf("%s/accept=%v", next, want))
		require.Equal(t, want, err == nil, "lifecycle campaign counterexample\n%s\nerr=%v", trace, err)
		if want {
			state = next
			reserved = true
			require.NotNil(t, x.lastOutput, "%s", trace)
		} else {
			require.Nil(t, x.lastOutput, "a refused transition has no output\n%s", trace)
			require.Equal(t, before, x.lrc(t), "a refused transition leaves the record\n%s", trace)
		}
		require.Equal(t, qualRecordFrame([]byte("TOKEN-abcdef"), binary.BigEndian.AppendUint64(nil, 1), []byte(state)), x.lrc(t),
			"lifecycle record\n%s", trace)
		got := qualActivationValue(t, x.f.x.f.store, budget)
		require.Equal(t, reserved, len(got) != 0, "a reservation persists only with its transition\n%s", trace)
	}
	x.h.verifyError, x.h.reserveError, x.ph.parentError = nil, nil, nil
}

// TestQualSP269SetupLifecycleCampaign is the recorded seeded budget of C7.
func TestQualSP269SetupLifecycleCampaign(t *testing.T) {
	seeds, stream := sp269Budget(64, 1024)
	stats := sp269Stats{}
	for seed := 0; seed < seeds; seed++ {
		data := sp269SeedStream("setup-lifecycle", uint64(seed), stream)
		t.Run(fmt.Sprintf("seed-%d", seed), func(t *testing.T) { sp269RunSetupLifecycle(t, data, stats) })
	}
	t.Logf("setup lifecycle: %d seeds x %d stream bytes; outcomes: %s", seeds, stream, stats)
}
