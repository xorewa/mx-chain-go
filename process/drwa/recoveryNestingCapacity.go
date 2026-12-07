package drwa

// recoveryNestingCapacity is the resource-only measurement for a sequenced
// recovery profile. Nodes at every depth remain in the same live aggregate
// until their owning class reaches a lawful terminal transition. The report
// is not an admission, an authority rule, a schedule or a release selection.
type recoveryNestingCapacity struct {
	protectedEntries, protectedRecordBytes uint64
	aggregate                              governedActionCapacityFootprint
}

// measureRecoveryNestingCapacity measures a finite tree-shaped reservation
// envelope. roots, children and depth are explicit caller-supplied support
// bounds, with depth zero denoting the adopted flat shape. recordBytes is the
// independently measured per-live-entry maximum (including key and its widest
// live representation). Neither the input body nor the resulting report
// creates a native recovery or authorizes a parent/child relationship.
func measureRecoveryNestingCapacity(ordinary, protectedLimit, roots, children, depth,
	recordBytes, protectedBytes, hashBytes, aggregateBytes uint64) (recoveryNestingCapacity, bool) {
	none := recoveryNestingCapacity{}
	if roots == 0 || roots > protectedLimit || recordBytes == 0 || depth != 0 && children == 0 {
		return none, false
	}

	// Count each simultaneously live member, never reusing a parent's slot
	// for a child. The single-child case is linear in depth; calculate it
	// without iterating over a potentially large configured bound.
	count := roots
	if children == 1 {
		if depth > (protectedLimit-count)/roots {
			return none, false
		}
		count += roots * depth
	} else if depth != 0 {
		level := roots
		for i := uint64(0); i < depth; i++ {
			// For branching >=2, each successful iteration at least doubles
			// the next level; uint64 therefore bounds this loop to 64 steps.
			if level > (protectedLimit-count)/children {
				return none, false
			}
			level *= children
			count += level
		}
	}

	// Count and raw retained-state dimensions are separate and checked
	// before multiplication/addition. The aggregate is one native Batch.
	if count > protectedBytes/recordBytes || ordinary > ^uint64(0)-count {
		return none, false
	}
	footprint, fits := measureGovernedActionCapacity(ordinary+count, ordinary, count, hashBytes, aggregateBytes)
	if !fits {
		return none, false
	}
	return recoveryNestingCapacity{
		protectedEntries: count, protectedRecordBytes: count * recordBytes,
		aggregate: footprint,
	}, true
}
