package drwa

import (
	"bytes"
	"errors"
	"testing"

	"github.com/stretchr/testify/require"
)

// Labelled test suppliers: no native history, authority, execution, incident
// or operational intervention is asserted by any of these fixtures.
type r57PlaneDataSupplier struct {
	e   networkPlaneEvidence
	err error
}

func (s r57PlaneDataSupplier) readVerifiedNetworkPlane() (networkPlaneEvidence, error) {
	return s.e, s.err
}

func r57PlaneFixture(t *testing.T, group string) (*networkPlaneCodec, r57PlaneDataSupplier) {
	t.Helper()
	_, v := f2NetworkPlaneVectors(t)
	r := sp238Gate(t, qualRegistrationStore(t, 0)).codec
	c, err := newNetworkPlaneCodec(r, v(group, "network_domain"), 3)
	require.NoError(t, err)
	e := networkPlaneEvidence{
		envelope:  v(group, "gas_envelope"),
		binding:   v(group, "convergence_binding"),
		submitted: true,
		canonical: true,
		progress:  v(group, "complete_progress_frame_data_only"),
		local:     make([]*networkPlaneLocalEvidence, 3),
	}
	if group == "release_readiness" {
		e.metaReceipt = v("", "release_meta_receipt_opaque_fixture")
	} else {
		e.metaHead = v(group, "runtime_plane_head_frame_proposed")
	}
	for i := range e.local {
		_, _, carrier, err := c.ack(e.binding, uint32(i), bytes.Repeat([]byte{byte(0x43 + i)}, 32))
		require.NoError(t, err)
		e.local[i] = &networkPlaneLocalEvidence{shard: uint32(i), carrier: carrier, head: bytes.Clone(e.metaHead)}
	}
	return c, r57PlaneDataSupplier{e: e}
}

func TestQualR57PlaneBarrierStages(t *testing.T) {
	c, s := r57PlaneFixture(t, "plane_enter_fail_safe")
	o, err := c.observeNetworkPlaneBarrier(s)
	require.NoError(t, err)
	require.True(t, o.canonical && o.allACK && o.submitted)
	require.Equal(t, "FAIL_SAFE", o.mode)
	require.Equal(t, []bool{true, true, true}, o.applied)
	require.Equal(t, o.applied, o.acknowledged)
	require.Empty(t, o.releaseParent)

	// Local application and metachain ACK credit are different observations.
	pending, err := c.pending(s.e.binding)
	require.NoError(t, err)
	s.e.progress = pending
	s.e.local[1].carrier = nil
	s.e.local[2] = nil
	o, err = c.observeNetworkPlaneBarrier(s)
	require.NoError(t, err)
	require.True(t, o.canonical)
	require.False(t, o.allACK)
	require.Equal(t, []bool{true, true, false}, o.applied)
	require.Equal(t, []bool{false, false, false}, o.acknowledged)

	s.e = networkPlaneEvidence{submitted: true, envelope: s.e.envelope, binding: s.e.binding}
	o, err = c.observeNetworkPlaneBarrier(s)
	require.NoError(t, err)
	require.True(t, o.submitted)
	require.False(t, o.canonical || o.allACK)
	require.Equal(t, []bool{false, false, false}, o.applied)

	c, s = r57PlaneFixture(t, "release_readiness")
	o, err = c.observeNetworkPlaneBarrier(s)
	require.NoError(t, err)
	_, v := f2NetworkPlaneVectors(t)
	require.Equal(t, networkReleaseFamily, o.family)
	require.Equal(t, v("", "release_complete_parent_commitment_proposed"), o.releaseParent)
	s.e.metaReceipt = nil
	o, err = c.observeNetworkPlaneBarrier(s)
	require.NoError(t, err)
	require.False(t, o.allACK)
	require.Empty(t, o.releaseParent)

	c, s = r57PlaneFixture(t, "plane_exit_normal")
	o, err = c.observeNetworkPlaneBarrier(s)
	require.NoError(t, err)
	require.Equal(t, "NORMAL", o.mode)
	require.Empty(t, o.releaseParent)
}

func TestQualR57PlaneBarrierRefusals(t *testing.T) {
	for _, tc := range []struct {
		name, group string
		change      func(*networkPlaneEvidence)
	}{
		{"unobserved", "plane_enter_fail_safe", func(e *networkPlaneEvidence) { e.submitted, e.canonical = false, false }},
		{"submitted separate", "plane_enter_fail_safe", func(e *networkPlaneEvidence) { e.canonical = false }},
		{"malformed frame", "plane_enter_fail_safe", func(e *networkPlaneEvidence) { e.envelope = nil }},
		{"wrong local set", "plane_enter_fail_safe", func(e *networkPlaneEvidence) { e.local = e.local[:2] }},
		{"unavailable progress", "plane_enter_fail_safe", func(e *networkPlaneEvidence) { e.progress = nil }},
		{"wrong meta head", "plane_enter_fail_safe", func(e *networkPlaneEvidence) { e.metaHead = nil }},
		{"separate receipt", "plane_enter_fail_safe", func(e *networkPlaneEvidence) { e.metaReceipt = []byte{1} }},
		{"missing local observation", "plane_enter_fail_safe", func(e *networkPlaneEvidence) { e.local[0] = nil }},
		{"wrong locus", "plane_enter_fail_safe", func(e *networkPlaneEvidence) { e.local[0].shard = 1 }},
		{"unavailable local head", "plane_enter_fail_safe", func(e *networkPlaneEvidence) { e.local[0].head = nil }},
		{"unavailable local credit", "plane_enter_fail_safe", func(e *networkPlaneEvidence) { e.local[0].carrier = nil }},
		{"malformed carrier", "plane_enter_fail_safe", func(e *networkPlaneEvidence) { e.local[0].carrier = []byte{1} }},
		{"mismatched carrier", "plane_enter_fail_safe", func(e *networkPlaneEvidence) { e.local[0].carrier = e.local[1].carrier }},
		{"release not a plane head", "release_readiness", func(e *networkPlaneEvidence) { e.metaHead = []byte{1} }},
		{"release receipt width", "release_readiness", func(e *networkPlaneEvidence) { e.metaReceipt = []byte{1} }},
		{"release local head", "release_readiness", func(e *networkPlaneEvidence) { e.local[0].head = []byte{1} }},
		{"missing release carrier", "release_readiness", func(e *networkPlaneEvidence) { e.local[0].carrier = nil }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			c, s := r57PlaneFixture(t, tc.group)
			tc.change(&s.e)
			o, err := c.observeNetworkPlaneBarrier(s)
			require.Error(t, err)
			require.Zero(t, o)
		})
	}
	c, s := r57PlaneFixture(t, "plane_enter_fail_safe")
	_, _, alternate, err := c.ack(s.e.binding, 0, bytes.Repeat([]byte{0x44}, 32))
	require.NoError(t, err)
	s.e.local[0].carrier = alternate
	_, err = c.observeNetworkPlaneBarrier(s)
	require.Error(t, err)

	_, err = c.observeNetworkPlaneBarrier(nil)
	require.Error(t, err)
	_, err = (*networkPlaneCodec)(nil).observeNetworkPlaneBarrier(s)
	require.Error(t, err)
	s.err = errors.New("labelled native source unavailable")
	_, err = c.observeNetworkPlaneBarrier(s)
	require.ErrorIs(t, err, s.err)
}

type r57IncidentAssessmentSupplier struct {
	classifier bool
	paths      []retainedPathAssessment
	err        error
}

func (s r57IncidentAssessmentSupplier) readIndependentIncidentAssessment(_, _ []byte) (bool, []retainedPathAssessment, error) {
	return s.classifier, s.paths, s.err
}

func r57AssessedPaths() []retainedPathAssessment {
	var paths []retainedPathAssessment
	for _, path := range []retainedPath{retainedSettlement, retainedReceipt, retainedPromotion, retainedRecovery, retainedReplication, retainedRelease} {
		paths = append(paths, retainedPathAssessment{path, true, true, true, true, true, true})
	}
	return paths
}

func TestQualR57IndependentContainmentAssessment(t *testing.T) {
	c, s := r57PlaneFixture(t, "plane_enter_fail_safe")
	// Operational observations only: no defect reproduced, no evaluator
	// modified, no network operation performed. Even full plane convergence
	// does not settle whether independently assessed retained paths are safe.
	assessor := r57IncidentAssessmentSupplier{classifier: true, paths: r57AssessedPaths()}
	out, err := c.observeNetworkIncident(s, assessor)
	require.NoError(t, err)
	require.True(t, out.planeAllACK)
	require.False(t, out.containmentRequired)
	for i := range assessor.paths {
		t.Run(string(assessor.paths[i].path), func(t *testing.T) {
			bad := r57IncidentAssessmentSupplier{classifier: true, paths: r57AssessedPaths()}
			bad.paths[i].obligations = false // independently unqualified report
			out, err = c.observeNetworkIncident(s, bad)
			require.NoError(t, err)
			require.True(t, out.planeAllACK && out.containmentRequired)
			require.Equal(t, []retainedPath{bad.paths[i].path}, out.unqualified)
			require.Equal(t, i >= 4, out.independentReleaseRequired)
		})
	}
	assessor.classifier = false
	out, err = c.observeNetworkIncident(s, assessor)
	require.NoError(t, err)
	require.True(t, out.containmentRequired && out.classifierUnqualified)
	assessor.classifier = true
	for _, bad := range []incidentAssessmentSource{
		nil,
		r57IncidentAssessmentSupplier{err: errors.New("unavailable")},
		r57IncidentAssessmentSupplier{classifier: true, paths: assessor.paths[:5]},
		r57IncidentAssessmentSupplier{classifier: true, paths: append(r57AssessedPaths()[:5], assessor.paths[0])},
		r57IncidentAssessmentSupplier{classifier: true, paths: append(r57AssessedPaths()[:5], retainedPathAssessment{path: "unknown"})},
	} {
		out, err = c.observeNetworkIncident(s, bad)
		require.NoError(t, err)
		require.True(t, out.containmentRequired && out.classifierUnqualified && out.independentReleaseRequired)
		require.Len(t, out.unqualified, 6)
	}
	s.e.progress, err = c.pending(s.e.binding)
	require.NoError(t, err)
	out, err = c.observeNetworkIncident(s, assessor)
	require.NoError(t, err)
	require.False(t, out.planeAllACK)
	require.True(t, out.containmentRequired)
	s.err = errors.New("unavailable plane")
	out, err = c.observeNetworkIncident(s, assessor)
	require.ErrorIs(t, err, s.err)
	require.True(t, out.containmentRequired)
}

func TestQualR57PlaneExitLink(t *testing.T) {
	c, failed := r57PlaneFixture(t, "plane_enter_fail_safe")
	_, ready := r57PlaneFixture(t, "release_readiness")
	_, normal := r57PlaneFixture(t, "plane_exit_normal")
	require.NoError(t, c.observeNetworkPlaneExitLink(failed, ready, normal))
	require.Error(t, c.observeNetworkPlaneExitLink(nil, ready, normal))
	require.Error(t, c.observeNetworkPlaneExitLink(normal, ready, normal))
	require.Error(t, c.observeNetworkPlaneExitLink(failed, failed, normal))
	require.Error(t, c.observeNetworkPlaneExitLink(failed, ready, failed))
	require.Error(t, c.observeNetworkPlaneExitLink(failed, ready, nil))
	ready.e.metaReceipt = nil
	require.Error(t, c.observeNetworkPlaneExitLink(failed, ready, normal))
	// The data-only release parent is bound to the exact receipt, even if
	// the independently supplied report contains another same-width label.
	ready.e.metaReceipt = bytes.Repeat([]byte{1}, 32)
	require.Error(t, c.observeNetworkPlaneExitLink(failed, ready, normal))
}

func TestQualR57PlaneObservationMeasurements(t *testing.T) {
	for _, group := range []string{"plane_enter_fail_safe", "release_readiness", "plane_exit_normal"} {
		c, s := r57PlaneFixture(t, group)
		o, err := c.observeNetworkPlaneBarrier(s)
		require.NoError(t, err)
		require.True(t, o.allACK)
		localBytes := 0
		for _, local := range s.e.local {
			localBytes += len(local.head) + len(local.carrier)
			require.LessOrEqual(t, len(local.carrier), c.codec.maxBytes)
			require.LessOrEqual(t, len(local.head), c.codec.maxBytes)
		}
		for _, raw := range [][]byte{s.e.envelope, s.e.binding, s.e.metaHead, s.e.progress, s.e.metaReceipt} {
			require.LessOrEqual(t, len(raw), c.codec.maxBytes)
		}
		t.Logf("%s: native codec record ceiling=%d, execution shards=%d, envelope=%d, binding=%d, meta head=%d, complete progress=%d, separate meta receipt=%d, local head+carrier total=%d",
			group, c.codec.maxBytes, c.shards, len(s.e.envelope), len(s.e.binding), len(s.e.metaHead), len(s.e.progress), len(s.e.metaReceipt), localBytes)
	}
}
