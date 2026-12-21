package drwa

import (
	"testing"

	"github.com/stretchr/testify/require"
)

// Pointer suppliers that dereference their own state, as a real native
// owner would. A typed-nil supplier is an absent source, not a reader.
type sp260PointerPlaneSupplier struct{ e networkPlaneEvidence }

func (s *sp260PointerPlaneSupplier) readVerifiedNetworkPlane() (networkPlaneEvidence, error) {
	return s.e, nil
}

type sp260PointerAssessmentSupplier struct{ paths []retainedPathAssessment }

func (s *sp260PointerAssessmentSupplier) readIndependentIncidentAssessment(_, _ []byte) (bool, []retainedPathAssessment, error) {
	return true, s.paths, nil
}

// A typed-nil plane or assessment source must refuse like an absent one:
// no panic, no observation, containment still required.
func TestQualClaudeSixSP260TypedNilSourcesRefuse(t *testing.T) {
	c, plane := r57PlaneFixture(t, "plane_enter_fail_safe")

	var nilPlane *sp260PointerPlaneSupplier
	var o networkPlaneObservation
	var err error
	require.NotPanics(t, func() { o, err = c.observeNetworkPlaneBarrier(nilPlane) })
	require.ErrorIs(t, err, errConvergence)
	require.Zero(t, o)

	var nilAssessor *sp260PointerAssessmentSupplier
	var out incidentContainmentObservation
	require.NotPanics(t, func() { out, err = c.observeNetworkIncident(plane, nilAssessor) })
	require.NoError(t, err)
	require.True(t, out.planeAllACK)
	require.True(t, out.containmentRequired && out.classifierUnqualified && out.independentReleaseRequired)
	require.Len(t, out.unqualified, 6)

	require.NotPanics(t, func() { out, err = c.observeNetworkIncident(nilPlane, nilAssessor) })
	require.ErrorIs(t, err, errConvergence)
	require.True(t, out.containmentRequired)
	require.False(t, out.planeAllACK)

	// The same pointer supplier, when present, is read normally.
	present := &sp260PointerAssessmentSupplier{paths: r57AssessedPaths()}
	out, err = c.observeNetworkIncident(&sp260PointerPlaneSupplier{e: plane.e}, present)
	require.NoError(t, err)
	require.False(t, out.containmentRequired)

	var nilExit *sp260PointerPlaneSupplier
	require.NotPanics(t, func() { err = c.observeNetworkPlaneExitLink(nilExit, plane, plane) })
	require.Error(t, err)
}

// The barrier binds the observation to the native codec's configured
// execution-shard census: a missing, an extra or a foreign-position local
// observation refuses, and a codec with no configured shard is never built.
func TestQualClaudeSixSP260BarrierBindsConfiguredShardCensus(t *testing.T) {
	for _, group := range []string{"plane_enter_fail_safe", "release_readiness"} {
		t.Run(group, func(t *testing.T) {
			c, s := r57PlaneFixture(t, group)
			o, err := c.observeNetworkPlaneBarrier(s)
			require.NoError(t, err)
			require.Len(t, o.applied, int(c.shards))
			require.True(t, o.allACK)

			short := s
			short.e.local = append([]*networkPlaneLocalEvidence(nil), s.e.local[:len(s.e.local)-1]...)
			o, err = c.observeNetworkPlaneBarrier(short)
			require.ErrorIs(t, err, errConvergence)
			require.Zero(t, o)

			long := s
			extra := *s.e.local[0]
			extra.shard = c.shards
			long.e.local = append(append([]*networkPlaneLocalEvidence(nil), s.e.local...), &extra)
			o, err = c.observeNetworkPlaneBarrier(long)
			require.ErrorIs(t, err, errConvergence)
			require.Zero(t, o)

			swapped := s
			swapped.e.local = append([]*networkPlaneLocalEvidence(nil), s.e.local...)
			swapped.e.local[0], swapped.e.local[1] = swapped.e.local[1], swapped.e.local[0]
			_, err = c.observeNetworkPlaneBarrier(swapped)
			require.ErrorIs(t, err, errConvergence)
		})
	}

	_, v := f2NetworkPlaneVectors(t)
	r := sp238Gate(t, qualRegistrationStore(t, 0)).codec
	c, err := newNetworkPlaneCodec(r, v("plane_enter_fail_safe", "network_domain"), 0)
	require.ErrorIs(t, err, errConvergence)
	require.Nil(t, c)
	_, err = c.observeNetworkPlaneBarrier(r57PlaneDataSupplier{})
	require.ErrorIs(t, err, errConvergence)
}
