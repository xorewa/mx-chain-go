package drwa

import (
	"testing"

	"github.com/stretchr/testify/require"
)

// S1/P04 v1, source-completion projection. Architecture L10558–10563
// requires persistent pending-result correlation and a durable terminal
// replay barrier. SEC-05 L6881 requires separate progress assumptions.
// The canonical outcome, route and retained funding are fixture inputs;
// the test does not model native debit, destination credit/return or the
// canonical proof producer. Every action is a lawful same-outcome
// continuation, a temporary unavailable prerequisite, or restart.
func TestQualSP217SourceCompletionModelV1(t *testing.T) {
	type action struct {
		name      string
		restart   bool
		available bool
	}
	actions := []action{
		{name: "restart", restart: true},
		{name: "wait", available: false},
		{name: "complete", available: true},
	}
	for _, route := range []string{"ESDTTransfer", "ESDTNFTTransfer", "MultiESDTNFTTransfer", "DRWAAuthorizedTransfer", "DRWAAdministrativeTransfer"} {
		for _, outcome := range []string{"settled", "refunded"} {
			t.Run(route+"/"+outcome, func(t *testing.T) {
				// Each state is independently reconstructed using the
				// shortest forward history. There are two states and
				// three actions: every edge is checked against the owner.
				for _, terminal := range []bool{false, true} {
					phase := "pending"
					if terminal {
						phase = "terminal"
					}
					for _, a := range actions {
						t.Run(phase+"/"+a.name, func(t *testing.T) {
							w, effects, host := valueCompletionWorld(t, route, outcome)
							complete := func(gas uint64) error {
								return runValueCompletion(t, w, effects, host, host.identity, host.canonical, gas)
							}
							if terminal {
								require.NoError(t, complete(sp279Old.Completion))
								w.restart()
							}
							check := func(done bool) {
								retained, err := w.funding.Read(route, host.identity.effect)
								require.NoError(t, err)
								require.Equal(t, sp279Old, retained.Price)
								count, _, err := effects.Read(host.identity.token)
								require.NoError(t, err)
								result, err := host.read(fixtureResultKey)
								require.NoError(t, err)
								open, err := host.Open(host.identity)
								require.NoError(t, err)
								require.Equal(t, !done, open)
								if done {
									require.Equal(t, CarrierTerminal, retained.Phase)
									require.Zero(t, count)
									require.Equal(t, host.canonical, result)
								} else {
									require.Equal(t, CarrierOpen, retained.Phase)
									require.EqualValues(t, 1, count)
									require.Empty(t, result)
								}
							}
							check(terminal)
							root := w.root()
							next := terminal || (!a.restart && a.available)
							switch {
							case a.restart:
								w.restart()
							case terminal:
								// A replay of the same retained result is
								// an idempotent acknowledgement, not new work.
								require.NoError(t, complete(0))
							case !a.available:
								host.fail = "before"
								require.Error(t, complete(sp279Old.Completion))
								host.fail = ""
							default:
								require.NoError(t, complete(sp279Old.Completion))
							}
							if next == terminal {
								require.Equal(t, root, w.root())
								require.Zero(t, w.store.JournalLen())
							}
							check(next)
							// Conditional progress: after any pending edge,
							// availability and the same retained evidence
							// permit one completion. Terminal needs no work.
							if !next {
								require.NoError(t, complete(sp279Old.Completion))
								check(true)
							}
						})
					}
				}
			})
		}
	}
}
