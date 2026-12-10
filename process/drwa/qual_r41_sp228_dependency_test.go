package drwa

import (
	"maps"
	"testing"

	"github.com/stretchr/testify/require"
)

// The opaque class plan is provided by the test-only class owner. The
// original flat fixture's longer plan is measured separately; no real class
// plan, real signer or release capacity is assumed.
func qualR41DependencyPayload(role string, parent []byte, plan []byte) []byte {
	fields := [][]byte{qualRecordFrame([]byte(role)), plan}
	if parent != nil {
		fields = append(fields, parent)
	}
	return qualRecordFrame(fields...)
}

func TestQualR41SP228DependencyAdmissionReadback(t *testing.T) {
	w := sp228WorldNew(t, 4, 2, 2)
	plan := []byte("fixture")
	var ordinary [][]byte
	for i := 0; i < 2; i++ {
		id, err := w.ordinaryProposal(sp228Token)
		require.NoError(t, err)
		ordinary = append(ordinary, id)
	}
	p := w.proposal(sp228Recovery, sp228Token, qualR41DependencyPayload(scopedCDA, nil, plan))
	w.claim(p, false, scopedCDA)
	parent, err := w.submit(p, w.admission(p, scopedPR, scopedPA))
	require.NoError(t, err)
	h := w.g.host.(*protectedAdmissionHost)
	// A detached linked document cannot refer to an unstarted parent.
	draft := w.proposal(sp228Recovery, sp228Token, qualR41DependencyPayload(scopedPR, parent, plan))
	draftEnvelope, draftDigest, draftID := w.identity(draft)
	draftBody, _, err := h.recovery(draftEnvelope)
	require.NoError(t, err)
	w.refused("dependency read refusal", errGovernedActionRecord, func() error {
		return h.checkRecoveryDependency(draftBody, draftID, draftDigest, draftEnvelope, false, 0)
	})
	w.at(w.now + 5)
	require.NoError(t, w.g.authorize(w.ctx, parent, w.execution(parent, scopedPR, scopedPA, scopedSA)))
	w.status[string(parent)] = "EXECUTABLE"
	require.NoError(t, w.g.start(w.ctx, parent, []byte("class owner start")))
	w.status[string(parent)] = "IN_PROGRESS"
	_, _, err = w.boundary.Commit()
	require.NoError(t, err)
	w.open()

	child := w.proposal(sp228Recovery, sp228Token, qualR41DependencyPayload(scopedPR, parent, plan))
	childID := w.claim(child, false, scopedPR)
	evidence := w.admission(child, scopedPA, scopedSA)
	// A class phase read is required before admitting a dependent record.
	w.refused("no phase fact", errGovernedActionRecord, func() error {
		_, err := w.g.proposeAdmitted(w.ctx, child, evidence)
		return err
	})
	w.owner.dependency = &protectedRecoveryDependencyFact{parent: parent, child: childID, essentialRole: scopedPR, cannotExpire: true, cannotCancel: true}
	h = w.g.host.(*protectedAdmissionHost)
	env, digest, _ := w.identity(child)
	body, _, err := h.recovery(env)
	require.NoError(t, err)
	// Independent read-only checks on the canonical record and detached
	// metadata. The checks do not submit or execute any operation.
	for _, change := range []func(*protectedRecoveryBody){
		func(b *protectedRecoveryBody) { b.targets = nil },
		func(b *protectedRecoveryBody) { b.token = []byte("UNSET-abcdef") },
		func(b *protectedRecoveryBody) { b.parent = make([]byte, 32) },
		func(b *protectedRecoveryBody) { b.targets = []string{scopedFCA} },
	} {
		invalid := body
		change(&invalid)
		w.refused("dependency read refusal", errGovernedActionRecord, func() error { return h.checkRecoveryDependency(invalid, childID, digest, env, false, 0) })
	}
	w.refused("dependency read refusal", errGovernedActionRecord, func() error { return h.checkRecoveryDependency(body, childID, digest, env, true, 0) })
	w.refused("dependency read refusal", errInvalidRegistrationRecord, func() error { return h.checkRecoveryDependency(body, childID, digest, make([]byte, 4096), false, 0) })
	w.refused("dependency read refusal", errGovernedActionRecord, func() error { return h.checkRecoveryDependency(body, childID, digest, env, false, h.retainedBytes) })
	w.owner.dependency.cannotCancel = false
	w.refused("dependency read refusal", errGovernedActionRecord, func() error { return h.checkRecoveryDependency(body, childID, digest, env, false, 0) })
	w.owner.dependency.cannotCancel = true
	originalHost := h.inner
	h.inner = struct{ governedActionHost }{originalHost}
	w.refused("dependency read refusal", errGovernedActionRecord, func() error { return h.checkRecoveryDependency(body, childID, digest, env, false, 0) })
	h.inner = originalHost

	row, err := scopedRecoveryRowFor([]string{scopedPR}, false)
	require.NoError(t, err)
	view := w.auth.s.v
	require.NoError(t, h.dependencyAuthorityIndependent(body, view, row))
	invalid := body
	invalid.parent = make([]byte, 32)
	w.refused("dependency read refusal", errGovernedActionRecord, func() error { return h.dependencyAuthorityIndependent(invalid, view, row) })
	invalid.parent = ordinary[0]
	w.refused("dependency read refusal", errGovernedActionRecord, func() error { return h.dependencyAuthorityIndependent(invalid, view, row) })
	view.current = maps.Clone(view.current)
	delete(view.current, scopedCDA)
	w.refused("dependency read refusal", errGovernedActionRecord, func() error { return h.dependencyAuthorityIndependent(body, view, row) })
	view.current = maps.Clone(w.auth.s.v.current)
	delete(view.current, scopedPA)
	w.refused("dependency read refusal", errGovernedActionRecord, func() error { return h.dependencyAuthorityIndependent(body, view, row) })
	// The original full opaque plan does not fit when the link is included.
	large := child
	large.payload = qualR41DependencyPayload(scopedPR, parent, make([]byte, 64))
	wideEnv, wideDigest, wideID := w.identity(large)
	wideBody, _, err := h.recovery(wideEnv)
	require.NoError(t, err)
	w.refused("dependency read refusal", errGovernedActionRecord, func() error { return h.checkRecoveryDependency(wideBody, wideID, wideDigest, wideEnv, false, 0) })
	w.claim(large, false, scopedPR)
	wideEvidence := w.admission(large, scopedPA, scopedSA)
	w.refused("linked record over approved bound", errGovernedActionRecord, func() error {
		_, err := w.g.proposeAdmitted(w.ctx, large, wideEvidence)
		return err
	})

	// A third field is only canonical at the exact native identifier width.
	invalidDoc := child
	invalidDoc.payload = qualR41DependencyPayload(scopedPR, []byte("short"), plan)
	invalidEnv, _, _ := w.identity(invalidDoc)
	w.refused("invalid dependency document", errGovernedActionRecord, func() error { _, _, err := h.recovery(invalidEnv); return err })
	w.refused("invalid dependency start", errGovernedActionRecord, func() error { _, _, err := h.Start(nil, nil, invalidEnv, nil); return err })
	w.refused("uninstalled dependency start", errGovernedActionRecord, func() error { _, _, err := (&protectedAdmissionHost{}).Start(nil, nil, nil, nil); return err })
	// Rollback on an otherwise lawful proposal restores the committed root
	// and original occupancy before the next candidate.
	got, err := w.g.proposeAdmitted(w.ctx, child, evidence)
	require.NoError(t, err)
	require.Equal(t, childID, got)
	w.expect(sp228Token, ordinary, [][]byte{parent, childID})
	require.NoError(t, w.boundary.Abort())
	w.expect(sp228Token, ordinary, [][]byte{parent})
	w.refused("rolled-back child unavailable", errGovernedActionRecord, func() error { _, _, _, err := w.g.load(childID); return err })
	w.open()
	got, err = w.submit(child, evidence)
	require.NoError(t, err)
	require.Equal(t, childID, got)
	w.expect(sp228Token, ordinary, [][]byte{parent, childID})
	_, _, err = w.boundary.Commit()
	require.NoError(t, err)
	w.store = qualSP224Reopen(t, w.store)
	w.open()
	w.expect(sp228Token, ordinary, [][]byte{parent, childID})
	pr, pk, pv, err := w.g.load(parent)
	require.NoError(t, err)
	cr, ck, cv, err := w.g.load(childID)
	require.NoError(t, err)
	root, _, err := w.g.host.(*protectedAdmissionHost).recovery(pr.envelope)
	require.NoError(t, err)
	linked, _, err := w.g.host.(*protectedAdmissionHost).recovery(cr.envelope)
	require.NoError(t, err)
	require.Empty(t, root.parent)
	require.Equal(t, parent, linked.parent)
	require.Equal(t, "IN_PROGRESS", pr.status)
	require.Equal(t, "PROPOSED", cr.status)
	growth, err := protectedLiveRecordGrowth(w.g.codec, cr.envelope, cr.digest, cr.status)
	require.NoError(t, err)
	records := uint64(len(pk)+len(pv)+len(ck)+len(cv)) + growth
	occupancy, err := w.g.liveTokenActions([]byte(sp228Token))
	require.NoError(t, err)
	require.LessOrEqual(t, records, protectedDependencyRecords)
	require.Equal(t, protectedDependencyAggregate, uint64(len(occupancy.raw)))
	t.Logf("linked fixture: widest record total=%d aggregate=%d", records, len(occupancy.raw))
	w.at(w.now + 5)
	certificates := w.execution(childID, scopedPA, scopedSA, scopedATA)
	h = w.g.host.(*protectedAdmissionHost)
	w.owner.dependency.cannotExpire = false
	w.refused("dependency read refusal", errGovernedActionRecord, func() error { return h.Authorize(childID, cr.digest, cr.envelope, certificates) })
	w.refused("dependent start", errGovernedActionRecord, func() error { _, _, err := h.Start(childID, cr.digest, cr.envelope, certificates); return err })
	w.owner.dependency.cannotExpire = true
	require.NoError(t, w.g.authorize(w.ctx, childID, certificates))
	w.status[string(childID)] = "EXECUTABLE"
	require.NoError(t, w.g.start(w.ctx, childID, certificates))
	w.status[string(childID)] = "IN_PROGRESS"
	w.expect(sp228Token, ordinary, [][]byte{parent, childID})
	// With both reservations live the profile has no third slot. A linked
	// record itself is never a root even for the read-only pair validation.
	deeper := linked
	deeper.parent = childID
	deeper.targets = []string{scopedPA}
	w.refused("dependency read refusal", errGovernedActionRecord, func() error { return h.checkRecoveryDependency(deeper, parent, pr.digest, pr.envelope, true, 0) })
	w.refused("dependency read refusal", errGovernedActionRecord, func() error {
		return h.checkRecoveryDependency(deeper, make([]byte, 32), cr.digest, cr.envelope, false, 0)
	})
}

func TestQualR41SP228DependencyFullEncodedBudget(t *testing.T) {
	// The prior flat measurement excluded the immutable full parent ID.
	// Count that field using the actual codec instead of crediting it for free.
	w := sp228WorldNew(t, 4, 2, 2)
	p := w.proposal(sp228Recovery, sp228Token, sp228RecoveryPayload(scopedCDA))
	envelope, digest, id := w.identity(p)
	parentKey, err := w.g.key("action", w.g.domain, id)
	require.NoError(t, err)
	parentRaw, err := w.g.codec.frame(envelope, digest, []byte("IN_PROGRESS"), []byte{1}, make([]byte, 8), make([]byte, 8), nil)
	require.NoError(t, err)
	child := w.proposal(sp228Recovery, sp228Token, qualR41DependencyPayload(scopedPR, id, []byte("synthetic successor body")))
	envelope, digest, id = w.identity(child)
	childKey, err := w.g.key("action", w.g.domain, id)
	require.NoError(t, err)
	childRaw, err := w.g.codec.frame(envelope, digest, []byte("IN_PROGRESS"), []byte{1}, make([]byte, 8), make([]byte, 8), nil)
	require.NoError(t, err)
	parentBytes, childBytes := uint64(len(parentKey)+len(parentRaw)), uint64(len(childKey)+len(childRaw))
	require.False(t, protectedReservationFits(parentBytes, childBytes, protectedDependencyRecords))
	t.Logf("previous full class fixture plus parent link: records=%d (limit %d)", parentBytes+childBytes, protectedDependencyRecords)
}
