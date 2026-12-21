package drwa

import (
	"bytes"

	"github.com/multiversx/mx-chain-core-go/core/check"
)

// These are operational evidence categories, not GAS classes, wire values,
// consensus holds or permissions. Every retained class must be assessed
// independently of the plane effectivity report (Part A 2.4, F.6 O-10).
type retainedPath string

const (
	retainedSettlement  retainedPath = "settlement/refund"
	retainedReceipt     retainedPath = "receipt/ACK"
	retainedPromotion   retainedPath = "promotion"
	retainedRecovery    retainedPath = "bounded recovery"
	retainedReplication retainedPath = "replication"
	retainedRelease     retainedPath = "release-readiness"
)

type retainedPathAssessment struct {
	path                                                           retainedPath
	producer, provenance, valueGas, journal, finality, obligations bool
}

func (a retainedPathAssessment) complete() bool {
	return a.producer && a.provenance && a.valueGas && a.journal && a.finality && a.obligations
}

// incidentAssessmentSource is the independent incident supervisor's read-only
// assessment, never an evaluator fault injector or an operation input. A true
// dimension means independently demonstrated unaffected/repaired for the exact
// incident and execution surface. Nil, error, incomplete or unknown remains
// unqualified. No authority to halt, upgrade, or reopen is installed here.
type incidentAssessmentSource interface {
	readIndependentIncidentAssessment(action, release []byte) (classifierQualified bool, paths []retainedPathAssessment, err error)
}

// incidentContainmentObservation is incident-tooling feedback only. It
// reports the need for independent regulated-submission quarantine and a
// non-circular emergency procedure. No recommendation is a consensus flag,
// proof that quarantine was performed, or instruction to resume execution.
type incidentContainmentObservation struct {
	planeAllACK, containmentRequired, classifierUnqualified, independentReleaseRequired bool
	unqualified                                                                         []retainedPath
}

func observeIncidentContainment(plane networkPlaneObservation, source incidentAssessmentSource) incidentContainmentObservation {
	required := [...]retainedPath{retainedSettlement, retainedReceipt, retainedPromotion, retainedRecovery, retainedReplication, retainedRelease}
	out := incidentContainmentObservation{
		planeAllACK:         plane.family == networkPlaneFamily && plane.mode == "FAIL_SAFE" && plane.canonical && plane.allACK,
		containmentRequired: true, classifierUnqualified: true, independentReleaseRequired: true,
		unqualified: append([]retainedPath(nil), required[:]...),
	}
	if check.IfNilReflect(source) {
		return out
	}
	classifier, paths, err := source.readIndependentIncidentAssessment(bytes.Clone(plane.action), bytes.Clone(plane.release))
	if err != nil || len(paths) != len(required) {
		return out
	}
	seen := make(map[retainedPath]bool, len(required))
	for _, assessment := range paths {
		if _, exists := seen[assessment.path]; exists {
			return out
		}
		seen[assessment.path] = assessment.complete()
	}
	for _, path := range required {
		if _, exists := seen[path]; !exists {
			return out
		}
	}
	out.unqualified = nil
	for _, path := range required {
		if !seen[path] {
			out.unqualified = append(out.unqualified, path)
		}
	}
	out.classifierUnqualified = !classifier
	out.independentReleaseRequired = !seen[retainedReplication] || !seen[retainedRelease]
	out.containmentRequired = !out.planeAllACK || out.classifierUnqualified || len(out.unqualified) != 0
	return out
}

// observeNetworkIncident keeps the independent service assessment separate
// even when canonical plane evidence is unavailable. The returned observation
// never purports to establish that any external operational action occurred.
func (c *networkPlaneCodec) observeNetworkIncident(planeSource networkPlaneObservationSource, incidentSource incidentAssessmentSource) (incidentContainmentObservation, error) {
	plane, err := c.observeNetworkPlaneBarrier(planeSource)
	return observeIncidentContainment(plane, incidentSource), err
}
