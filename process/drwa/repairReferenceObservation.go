package drwa

// repairReferenceObservation is a detached occurrence count, not proof of
// interpretation, availability, last use, or native admission.
type repairReferenceObservation struct {
	original, supplied, matched int
}

type repairReferenceIdentity struct {
	kind, id, version, material string
}

func observeRepairReferenceOccurrences(original, supplied []LocalDependencyReference) repairReferenceObservation {
	out := repairReferenceObservation{original: len(original), supplied: len(supplied)}
	counts := make(map[repairReferenceIdentity]int)
	for _, ref := range supplied {
		id := repairReferenceIdentity{string(ref.Kind), string(ref.ID), string(ref.Version), string(ref.Hash)}
		counts[id]++
	}
	for _, ref := range original {
		id := repairReferenceIdentity{string(ref.Kind), string(ref.ID), string(ref.Version), string(ref.Hash)}
		if counts[id] > 0 {
			counts[id]--
			out.matched++
		}
	}
	return out
}
