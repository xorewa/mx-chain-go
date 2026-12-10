package drwa

import (
	"errors"
	"testing"

	"github.com/multiversx/mx-chain-core-go/core"
	"github.com/stretchr/testify/require"
)

// E.14.3/4: the current-stage boundary checks the current typed context before
// consulting a stage reader. No missing current or authorization fact may
// authorize a stage. These are detached producer fixtures, not admission.
func TestSP230CurrentStageUnavailableFacts(t *testing.T) {
	stages := []struct {
		name       string
		stage      PrivilegedStage
		key, fixed bool
	}{
		{"genesis", PrivilegedStageGenesisAdmission, true, false},
		{"preparation", PrivilegedStageRequalificationPreparation, true, true},
		{"currentization", PrivilegedStageCurrentization, true, true},
		{"sealing", PrivilegedStageSetupSealing, false, false},
		{"role effect", PrivilegedStageRoleEffect, false, false},
		{"role consuming", PrivilegedStageRoleConsumingExecution, false, false},
	}
	for _, tc := range stages {
		t.Run(tc.name, func(t *testing.T) {
			w := newQualSP230World(t, qualContainmentAddress)
			clock := qualHeaderTimeOwner(t)
			source := qualClockSource(clock, w.f.s)
			old := qualGovernedContext(t, clock, core.MetachainShardId, 110)
			current := qualGovernedContext(t, clock, core.MetachainShardId, 111)
			view := privilegedStageCurrent{stage: tc.stage, context: current,
				instant: w.request.instant, fixed: w.fixed, selected: w.fixed}
			unavailable := errors.New("fixture stage dependency unavailable")
			evidence := qualSP230Evidence(w.request)
			root, journal := w.root(), w.f.s.JournalLen()
			check := func(src HeaderTimeSource, at *HeaderTimeContext, r *qualSP230CurrentReader,
				d *qualSP230CurrentDriver, ev privilegedStageEvidence, want error, reads, approvals, governance, key int) {
				t.Helper()
				govCalls, keyCalls := w.gov.calls, w.key.calls
				err := w.gate.admitCurrent(tc.stage, src, at, r, d, ev)
				require.ErrorIs(t, err, want)
				require.Equal(t, reads, r.calls)
				require.Equal(t, approvals, d.calls)
				require.Equal(t, govCalls+governance, w.gov.calls)
				require.Equal(t, keyCalls+key, w.key.calls)
				require.Equal(t, root, w.root())
				require.Equal(t, journal, w.f.s.JournalLen())
			}
			accept := func(privilegedStageCurrent) error { return nil }
			check(nil, current, &qualSP230CurrentReader{view: view},
				&qualSP230CurrentDriver{read: accept}, evidence, ErrInactiveHeaderTime, 0, 0, 0, 0)
			check(source, nil, &qualSP230CurrentReader{view: view},
				&qualSP230CurrentDriver{read: accept}, evidence, ErrInactiveHeaderTime, 0, 0, 0, 0)
			check(source, old, &qualSP230CurrentReader{view: view},
				&qualSP230CurrentDriver{read: accept}, evidence, ErrInactiveHeaderTime, 0, 0, 0, 0)
			check(source, current, &qualSP230CurrentReader{view: view, err: unavailable},
				&qualSP230CurrentDriver{read: accept}, evidence, unavailable, 1, 0, 0, 0)
			oldView := view
			oldView.context = old
			check(source, current, &qualSP230CurrentReader{view: oldView},
				&qualSP230CurrentDriver{read: accept}, evidence, ErrPrivilegedConsent, 1, 0, 0, 0)
			check(source, current, &qualSP230CurrentReader{view: view},
				&qualSP230CurrentDriver{read: func(privilegedStageCurrent) error { return unavailable }},
				evidence, unavailable, 1, 1, 0, 0)
			w.gov.refuse = unavailable
			check(source, current, &qualSP230CurrentReader{view: view},
				&qualSP230CurrentDriver{read: accept}, evidence, unavailable, 1, 1, 1, 0)
			w.gov.refuse = nil
			keyCalls := 0
			if tc.key {
				keyCalls = 1
				missingKey := evidence
				missingKey.keyProof = nil
				check(source, current, &qualSP230CurrentReader{view: view},
					&qualSP230CurrentDriver{read: accept}, missingKey, errQualSP230KeyControl, 1, 1, 1, 1)
			}
			if tc.fixed {
				incomplete := view
				incomplete.selected.planDigest = nil
				check(source, current, &qualSP230CurrentReader{view: incomplete},
					&qualSP230CurrentDriver{read: accept}, evidence, ErrPrivilegedConsent, 1, 0, 0, 0)
			}
			missingAccount := evidence
			missingAccount.eoaProof = nil
			check(source, current, &qualSP230CurrentReader{view: view},
				&qualSP230CurrentDriver{read: accept}, missingAccount, ErrInvalidAccountWitness, 1, 1, 1, keyCalls)
			// Restore the same valid fixture to distinguish a refusal from a
			// permanently unavailable test setup.
			check(source, current, &qualSP230CurrentReader{view: view},
				&qualSP230CurrentDriver{read: accept}, evidence, nil, 1, 1, 1, keyCalls)
		})
	}
}
