package drwa

import (
	"bytes"
	"testing"

	"github.com/stretchr/testify/require"
)

// The two unnamed struct aliases preserve the exact detached report shapes
// from df7726fd8a: networkPlaneBarrier.go:35-41 and
// networkPlaneRepairObservation.go:49-56. Assignability in the test checks
// every field's name, type and order rather than only the release field.
type fresh23Retained601Plane = struct {
	family, mode                                         string
	action, release, prior, dependencies, headCommitment []byte
	submitted, canonical, allACK                         bool
	applied, acknowledged                                []bool
	releaseParent                                        []byte
}

type fresh23Retained601Repair = struct {
	readinessComplete, nativeProfileResolved, meaningsPreserved, rootContinuity, blockedDependency bool
	evidenceComplete                                                                               bool
	blocked                                                                                        []repairDependencyObservation
}

// The retained producer has a three-identity read, but INITIAL has neither
// a readiness action nor a release parent. This assertion checks method
// compatibility without constructing or installing the general receiver.
var _ interface {
	readVerifiedPlaneRepairEvidence(action, release, parent []byte) (planeRepairEvidence, error)
} = (*nativeInitialPlaneRepairEvidenceSource)(nil)

// Only the local INITIAL diagnostic is qualified here. The fixture is the
// labelled synthetic C1 history supplier with the existing native minimum
// trie and evaluated header; it is not an actual incident or release.
func TestQualFresh23SP2601InitialRepairInterface(t *testing.T) {
	x := newQualR31C1MetaProfile(t)
	boundRead := x.read
	var headers []*HeaderTimeContext
	x.source.profileRead = func(header *HeaderTimeContext) ([32]byte, error) {
		headers = append(headers, header)
		digest, err := boundRead(header)
		require.NoError(t, err)
		require.Equal(t, x.initial.profileDigest, digest)
		return digest, nil
	}

	// The retained report's only INITIAL identity is the verified genesis
	// release. There are no plane transition observations or ACKs.
	retained := fresh23Retained601Plane{release: bytes.Clone(x.initial.releaseDigest[:])}
	var initial networkPlaneObservation = retained
	var roundTrip fresh23Retained601Plane = initial
	require.Equal(t, retained, roundTrip)
	expected := fresh23Retained601Repair{nativeProfileResolved: true}

	for _, name := range []string{"first-read", "repeat-read"} {
		t.Run(name, func(t *testing.T) {
			before := len(headers)
			unchanged := qualR24InitialRepairState(t, x.db)
			result, err := x.owner.observeNativeInitialPlaneRepair(x.ctx, initial, 1, 1)
			require.NoError(t, err)
			var report fresh23Retained601Repair = result
			require.Equal(t, expected, report)
			require.Len(t, headers, before+1)
			require.Same(t, x.ctx, headers[before])
			require.Equal(t, x.initial.releaseDigest[:], initial.release)
			unchanged()
		})
	}

	// The retained repair-evidence seam itself establishes exactly one
	// dimension; unknown inventory, continuity and dependencies remain
	// unavailable, not established-empty or qualified.
	unchanged := qualR24InitialRepairState(t, x.db)
	var source planeRepairEvidenceSource = &nativeInitialPlaneRepairEvidenceSource{owner: x.owner, header: x.ctx}
	evidence, err := source.readVerifiedPlaneRepairEvidence(initial.action, initial.release, initial.releaseParent)
	require.NoError(t, err)
	require.Equal(t, planeRepairEvidence{nativeProfileResolved: true}, evidence)
	require.Len(t, headers, 3)
	require.Same(t, x.ctx, headers[2])
	unchanged()
}
