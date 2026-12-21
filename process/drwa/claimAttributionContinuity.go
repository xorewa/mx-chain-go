package drwa

import "math/big"

// claimAttributionEntry is a detached external reconciliation observation, not
// a native claim registry, eligibility record or authority. The original
// reference is the immutable obligation/effect/reservation identity supplied
// by the competent records owner; only attribution may change in a correction.
type claimAttributionEntry struct {
	original, subject string
	token             string
	nonce             uint64
	lotAcquired       HeaderMilliseconds
	quantity          *big.Int
	kind              claimAttributionKind
}

type claimAttributionKind uint8

const (
	attributionUnfulfilled claimAttributionKind = iota + 1
	attributionFulfilledNotBurned
	attributionPendingEffect
	attributionCapacityReservation
)

type claimAttributionSnapshot struct {
	programme            string
	version, predecessor uint64
	entries              []claimAttributionEntry
}

// validateClaimAttributionCorrection checks continuity of two supplied
// observations under D31. It cannot prove either observation complete,
// authentic, current or competent. It never provides approval, frees a
// reservation, mutates an observation or persists identity information. A
// quantity/status change belongs to separate canonical reconciliation, not
// an identity correction. Bounds are supplied by the owning context.
func validateClaimAttributionCorrection(before, after claimAttributionSnapshot, maxEntries, maxAmountBytes int) error {
	if before.programme == "" || before.programme != after.programme ||
		before.version == 0 || after.predecessor != before.version || after.version <= before.version ||
		len(before.entries) == 0 || len(before.entries) != len(after.entries) || len(before.entries) > maxEntries {
		return errSupplyAccounting
	}
	index := make(map[string]claimAttributionEntry, len(before.entries))
	for _, e := range before.entries {
		if !validClaimAttributionEntry(e, maxAmountBytes) {
			return errSupplyAccounting
		}
		if _, exists := index[e.original]; exists {
			return errSupplyAccounting
		}
		index[e.original] = e
	}
	for _, e := range after.entries {
		old, exists := index[e.original]
		if !exists || !validClaimAttributionEntry(e, maxAmountBytes) ||
			e.token != old.token || e.nonce != old.nonce || e.kind != old.kind ||
			e.lotAcquired != old.lotAcquired || e.quantity.Cmp(old.quantity) != 0 {
			return errSupplyAccounting
		}
		delete(index, e.original)
	}
	return nil
}

func validClaimAttributionEntry(e claimAttributionEntry, maxAmountBytes int) bool {
	return e.original != "" && e.subject != "" && e.token != "" &&
		e.kind >= attributionUnfulfilled && e.kind <= attributionCapacityReservation &&
		supplyIntegerFits(e.quantity, maxAmountBytes) && e.quantity.Sign() > 0
}

// An external allocation may divide one unchanged original obligation among
// several beneficiaries. The original immutable identity remains unique; each
// supplied allocation has a distinct identity within that observation. The
// competent records owner, not this arithmetic, establishes legal entitlement.
type syntheticClaimAllocation struct {
	original, identity, beneficiary string
	quantity                        *big.Int
}

func validateSyntheticClaimAllocations(s claimAttributionSnapshot, allocations []syntheticClaimAllocation, maxEntries, maxAmountBytes int) error {
	if _, err := syntheticTerminalDesignFor(s.programme); err != nil || s.version == 0 ||
		len(s.entries) == 0 || len(s.entries) > maxEntries || len(allocations) == 0 || len(allocations) > maxEntries {
		return keepNodeLocalFault(err, errSupplyAccounting)
	}
	remaining := make(map[string]*big.Int, len(s.entries))
	for _, e := range s.entries {
		if !validClaimAttributionEntry(e, maxAmountBytes) || remaining[e.original] != nil {
			return errSupplyAccounting
		}
		remaining[e.original] = new(big.Int).Set(e.quantity)
	}
	seen := make(map[string]bool, len(allocations))
	for _, a := range allocations {
		q := remaining[a.original]
		if q == nil || a.identity == "" || seen[a.identity] || a.beneficiary == "" ||
			!supplyIntegerFits(a.quantity, maxAmountBytes) || a.quantity.Sign() == 0 || q.Cmp(a.quantity) < 0 {
			return errSupplyAccounting
		}
		seen[a.identity] = true
		q.Sub(q, a.quantity)
	}
	for _, q := range remaining {
		if q.Sign() != 0 {
			return errSupplyAccounting
		}
	}
	return nil
}

// Preserve every original quantity, status, nonce and acquisition time across
// an attribution correction, and separately reconcile all allocations on both
// versions. Neither successful arithmetic nor synthetic labels prove current
// authority, succession, legal attribution, or eligibility to issue.
func validateSyntheticAllocationCorrection(before, after claimAttributionSnapshot, oldAllocations, newAllocations []syntheticClaimAllocation, maxEntries, maxAmountBytes int) error {
	if err := validateClaimAttributionCorrection(before, after, maxEntries, maxAmountBytes); err != nil {
		return err
	}
	if err := validateSyntheticClaimAllocations(before, oldAllocations, maxEntries, maxAmountBytes); err != nil {
		return err
	}
	return validateSyntheticClaimAllocations(after, newAllocations, maxEntries, maxAmountBytes)
}
