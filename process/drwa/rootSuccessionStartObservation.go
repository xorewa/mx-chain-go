package drwa

import "bytes"

// ObserveRootSuccessionStart composes the exact ceremony subject and the
// first verified fence observation. The owning reader authenticates both
// against the appropriate evaluated current state; this component reads
// only. Later progress uses the frozen transition, not renewed ceremony
// approval under a changed current root. No native authority is installed.
func ObserveRootSuccessionStart(reader RootSuccessionEvidenceReader, subject RootSuccessionSubject, initial RootTransitionProgress) error {
	if initial.Validate() != nil || initial.Phase != RootFenceDisseminating ||
		initial.Lineage != subject.Lineage || !bytes.Equal(initial.TransitionID, subject.TransitionID) ||
		!initial.Old.equal(subject.Old) || !initial.Target.equal(subject.Target) {
		return ErrRootEffectivity
	}
	return ObserveRootSuccessionCeremony(reader, subject)
}
