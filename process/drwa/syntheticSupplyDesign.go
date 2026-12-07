package drwa

import "github.com/multiversx/mx-chain-core-go/core"

// syntheticSupplyDesignDisposition is a non-authorizing catalogue result for
// owner244's exact six synthetic programmes. There is deliberately no admitted
// disposition. It is not an operation-class or scope encoding, a CEB policy
// producer, or a native execution input.
type syntheticSupplyDesignDisposition uint8

const (
	syntheticSupplyOutsideDesign syntheticSupplyDesignDisposition = iota
	syntheticSupplyDesignExcluded
	syntheticSupplyDesignHeld
)

// syntheticOrdinarySupplyDesign looks up the approved O1-A engineering target
// (entry244; A §2.5, L2989–2993, L5143–5147). O2-B/O3-C remain held: even an
// O1-eligible ordinary operation is never admitted. Reuse the existing disjoint
// direction, native family grammar and SETUP/OPEN lifecycle predicates. It
// establishes no programme identity from native state and supplies no factors,
// scope meanings, clearance, disposal approval or authority. Terminal supply
// has its separate normative contract, outside this catalogue.
func syntheticOrdinarySupplyDesign(programme string, class supplyAccountingClass, family core.ESDTType, function, lifecycle string) syntheticSupplyDesignDisposition {
	switch programme {
	case "synthetic-sp2-03-programme-1", "synthetic-sp2-03-programme-2", "synthetic-sp2-03-programme-3",
		"synthetic-sp2-03-programme-4", "synthetic-sp2-03-programme-5", "synthetic-sp2-03-programme-6":
	default:
		return syntheticSupplyOutsideDesign
	}
	if class != supplyOrdinaryIncrease && class != supplyOrdinaryDecrease {
		return syntheticSupplyOutsideDesign
	}
	if !supplyFamilyOperationSupported(family, function) {
		return syntheticSupplyDesignExcluded
	}
	increase, err := supplyAccountingDirection(class, function)
	if err != nil {
		return syntheticSupplyDesignExcluded
	}
	lifecycleRow := supplyProgrammeRow{setup: increase, open: true}
	if !lifecycleRow.allows(lifecycle) {
		return syntheticSupplyDesignExcluded
	}
	return syntheticSupplyDesignHeld
}
