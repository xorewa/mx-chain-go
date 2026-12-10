package drwa

import (
	"errors"
	"testing"

	"github.com/multiversx/mx-chain-core-go/core"
	"github.com/stretchr/testify/require"
)

type qualSP230CurrentReader struct {
	view  privilegedStageCurrent
	err   error
	calls int
}

func (r *qualSP230CurrentReader) IsInterfaceNil() bool { return r == nil }
func (r *qualSP230CurrentReader) ReadPrivilegedStageCurrent(_ PrivilegedStage, _ *HeaderTimeContext) (privilegedStageCurrent, error) {
	r.calls++
	return r.view, r.err
}

type qualSP230CurrentDriver struct {
	read  func(privilegedStageCurrent) error
	calls int
}

func (d *qualSP230CurrentDriver) IsInterfaceNil() bool { return d == nil }
func (d *qualSP230CurrentDriver) AuthorizePrivilegedStageCurrent(v privilegedStageCurrent) error {
	d.calls++
	return d.read(v)
}

func qualSP230Evidence(req privilegedStageRequest) privilegedStageEvidence {
	return privilegedStageEvidence{scope: req.instant.scope, keyProof: req.keyProof, witness: req.witness, eoaProof: req.eoaProof, byteLimit: req.byteLimit}
}

// Native account facts use real committed trie proofs. Stage/current selection
// and governance are deliberately labelled fixture owners, not production
// canonical admission or effect receipts.
func TestQualSP230CurrentStageGate(t *testing.T) {
	w := newQualSP230World(t, qualContainmentAddress)
	clock := qualHeaderTimeOwner(t)
	source := qualClockSource(clock, w.f.s)
	context := qualGovernedContext(t, clock, core.MetachainShardId, 110)
	reader := &qualSP230CurrentReader{}
	driver := &qualSP230CurrentDriver{read: func(v privilegedStageCurrent) error {
		require.Equal(t, context, v.context)
		require.Equal(t, reader.view, v)
		return nil
	}}
	view := func(stage PrivilegedStage) privilegedStageCurrent {
		return privilegedStageCurrent{stage: stage, context: context, instant: w.request.instant, fixed: w.fixed, selected: w.fixed}
	}
	admit := func(stage PrivilegedStage, r privilegedStageCurrentReader, d privilegedStageCurrentDriver, req privilegedStageRequest, want error) {
		t.Helper()
		root, journal := w.root(), w.f.s.JournalLen()
		err := w.gate.admitCurrent(stage, source, context, r, d, qualSP230Evidence(req))
		if want == nil {
			require.NoError(t, err)
		} else {
			require.ErrorIs(t, err, want)
		}
		require.Equal(t, root, w.root())
		require.Equal(t, journal, w.f.s.JournalLen())
	}

	for _, stage := range qualSP230AdmittedStages {
		reader.view = view(stage)
		admit(stage, reader, driver, w.request, nil)
		admit(stage, reader, (*qualSP230CurrentDriver)(nil), w.request, ErrPrivilegedStageNotInstalled)
		admit(stage, (*qualSP230CurrentReader)(nil), driver, w.request, ErrPrivilegedStageNotInstalled)
	}
	admit(PrivilegedStageTerminalException, reader, driver, w.request, ErrPrivilegedTerminalException)
	admit(0, reader, driver, w.request, ErrPrivilegedStageUnknown)
	stage := PrivilegedStageCurrentization
	p := w.gate.producers[stage]
	delete(w.gate.producers, stage)
	admit(stage, reader, driver, w.request, ErrPrivilegedStageNotInstalled)
	w.gate.producers[stage] = p

	reader.view = view(stage)
	fail := errors.New("fixture native current reader unavailable")
	reader.err = fail
	admit(stage, reader, driver, w.request, fail)
	reader.err = nil
	for _, alter := range []func(*privilegedStageCurrent){
		func(v *privilegedStageCurrent) { v.stage = PrivilegedStageSetupSealing },
		func(v *privilegedStageCurrent) { v.context = nil },
		func(v *privilegedStageCurrent) { v.instant.consumer = 1 },
		func(v *privilegedStageCurrent) { v.instant.scope.Target = []byte("different target") },
		func(v *privilegedStageCurrent) { v.selected.planDigest = []byte("different plan") },
	} {
		reader.view = view(stage)
		alter(&reader.view)
		calls := driver.calls
		admit(stage, reader, driver, w.request, ErrPrivilegedConsent)
		require.Equal(t, calls, driver.calls)
	}
	reader.view = view(stage)
	driver.read = func(privilegedStageCurrent) error { return fail }
	admit(stage, reader, driver, w.request, fail)
	driver.read = func(privilegedStageCurrent) error { return nil }
	admit(stage, reader, driver, w.request, nil)

	// A new executing context does not reuse a former stage receipt, even
	// where the account witness is still well formed.
	old := context
	context = qualGovernedContext(t, clock, core.MetachainShardId, 111)
	root := w.root()
	require.ErrorIs(t, w.gate.admitCurrent(stage, source, old, reader, driver, qualSP230Evidence(w.request)), ErrInactiveHeaderTime)
	admit(stage, reader, driver, w.request, ErrPrivilegedConsent)
	reader.view = view(stage)
	admit(stage, reader, driver, w.request, nil)
	require.Equal(t, root, w.root())

	// The stage owner's independently advanced canonical selection refuses a
	// lagging account witness. Reconstructing the gate retains no old permit.
	lag := w.request
	w.observe(true)
	reader.view = view(stage)
	require.Error(t, w.gate.admitCurrent(stage, source, context, reader, driver, qualSP230Evidence(lag)))
	g, err := newPrivilegedStageGate(w.gate.consent, w.gate.reader, w.gate.producers)
	require.NoError(t, err)
	w.gate = g
	require.Error(t, w.gate.admitCurrent(stage, source, context, reader, driver, qualSP230Evidence(lag)))
	admit(stage, reader, driver, w.request, nil)
}

func TestQualSP230CurrentScopeEquality(t *testing.T) {
	scope := qualConsentScope()
	require.True(t, samePrivilegedScope(scope, scope))
	for _, alter := range []func(*PrivilegedConsentScope){
		func(s *PrivilegedConsentScope) { s.Domain = nil },
		func(s *PrivilegedConsentScope) { s.Token = nil },
		func(s *PrivilegedConsentScope) { s.Program = nil },
		func(s *PrivilegedConsentScope) { s.Target = nil },
		func(s *PrivilegedConsentScope) { s.Roles = nil },
		func(s *PrivilegedConsentScope) { s.Address = nil },
	} {
		other := scope
		alter(&other)
		require.False(t, samePrivilegedScope(scope, other))
	}
}

// Composes the existing adopted scoped-policy verifier at the same header
// context as the evidence gate. The driver and canonical selection remain
// synthetic stage-owner fixtures; no lifecycle write is inferred.
func TestQualSP230CurrentScopedDriverChecks(t *testing.T) {
	w := newQualSP230World(t, qualContainmentAddress)
	all := qualSP227Rosters(t)
	f := qualSP227ConstitutionNew(t, all, all[0].Programme)
	stage := PrivilegedStageRequalificationPreparation
	f.r.phase = scopedStart
	f.s.v.status = "EXECUTABLE"
	f.r.domain = w.scope.Domain
	f.r.action = w.fixed.actionID
	f.r.digest = w.fixed.planDigest
	f.bindRequest()
	want := []scopedAuthorityRequirement{qualSP227Want(scopedPA, "start", scopedCurrent)}
	proofs := f.sign(t, want)
	reader := &qualSP230CurrentReader{}
	driver := &qualSP230CurrentDriver{read: func(v privilegedStageCurrent) error {
		require.Equal(t, w.fixed, v.fixed)
		require.Equal(t, f.r.domain, v.instant.scope.Domain)
		require.Equal(t, f.r.action, v.fixed.actionID)
		require.Equal(t, f.r.digest, v.fixed.planDigest)
		return verifyScopedAuthorityAt(v.context, f.codec, f.s, f.r, proofs, f.limits)
	}}
	check := func(want error) {
		t.Helper()
		reader.view = privilegedStageCurrent{stage: stage, context: f.s.v.time, instant: w.request.instant, fixed: w.fixed, selected: w.fixed}
		root, journal := w.root(), w.f.s.JournalLen()
		err := w.gate.admitCurrent(stage, f.source, f.s.v.time, reader, driver, qualSP230Evidence(w.request))
		if want == nil {
			require.NoError(t, err)
		} else {
			require.ErrorIs(t, err, want)
		}
		require.Equal(t, root, w.root())
		require.Equal(t, journal, w.f.s.JournalLen())
	}
	check(nil)
	f.r.purpose = "unadmitted purpose"
	f.bindRequest()
	proofs = f.sign(t, want)
	check(errInvalidAuthoritySignatures)
	f.r.purpose = ""
	f.bindRequest()
	proofs = f.sign(t, want)
	f.s.v.time = qualGovernedContext(t, f.clock, core.MetachainShardId, 104)
	check(errGovernedActionTime)
	f.s.v.time = qualGovernedContext(t, f.clock, core.MetachainShardId, 105)
	check(nil)
	f.s.v.time = qualGovernedContext(t, f.clock, core.MetachainShardId, 120)
	check(errGovernedActionTime)

	// An already started fixed action is driven by its persisted owner, not
	// by re-applying the start window after its expiry.
	f.r.phase = scopedDrive
	f.bindRequest()
	f.s.v.status = "IN_PROGRESS"
	proofs = nil
	f.s.v.time = qualGovernedContext(t, f.clock, core.MetachainShardId, 121)
	check(nil)
	f.s.v.activeOwner = nil
	check(errInvalidAuthoritySignatures)
}
