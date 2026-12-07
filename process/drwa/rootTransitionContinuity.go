package drwa

import "bytes"

// ValidateAdjacentRootProgress checks continuity between two separately
// authenticated adjacent observations of the same fixed root succession.
// The canonical root owner supplies the observations in native application
// order; this check authenticates neither observation and cannot write a
// phase, install a root, grant authority, or exit FAIL_SAFE.
func ValidateAdjacentRootProgress(prior, next RootTransitionProgress) error {
	if prior.Validate() != nil || next.Validate() != nil {
		return ErrRootEffectivity
	}
	if prior.Lineage != next.Lineage || !bytes.Equal(prior.TransitionID, next.TransitionID) ||
		!prior.Old.equal(next.Old) || !prior.Target.equal(next.Target) || prior.Shards != next.Shards {
		return ErrRootEffectivity
	}
	if next.Phase < prior.Phase || next.Phase > prior.Phase+1 {
		return ErrRootEffectivity
	}
	// Canonical, final ACK credit is retained for this exact transition.
	// The owner supplies the same complete shard universe at every step.
	if !rootCreditsRetained(prior.FenceACK, next.FenceACK) ||
		!rootCreditsRetained(prior.TargetReadyACK, next.TargetReadyACK) ||
		!rootCreditsRetained(prior.CurrentACK, next.CurrentACK) ||
		!rootCreditsRetained(prior.ClearACK, next.ClearACK) {
		return ErrRootEffectivity
	}
	return nil
}

// rootCreditsRetained compares already validated shard-credit sets; order in
// the detached representation is irrelevant.
func rootCreditsRetained(prior, next []uint32) bool {
	seen := make(map[uint32]struct{}, len(next))
	for _, shard := range next {
		seen[shard] = struct{}{}
	}
	for _, shard := range prior {
		if _, ok := seen[shard]; !ok {
			return false
		}
	}
	return true
}
