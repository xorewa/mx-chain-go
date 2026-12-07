package drwa

import "bytes"

// repairPositionReport records independent facts about two already-decoded
// position observations. Neither root/version compatibility nor admission is
// established by these three observations.
type repairPositionReport struct {
	token, family, quantity bool
}

func reportRepairPosition(first, second *initializedPositionState) repairPositionReport {
	if first == nil || second == nil {
		return repairPositionReport{}
	}
	return repairPositionReport{
		token:    len(first.token) != 0 && bytes.Equal(first.token, second.token),
		family:   first.family == second.family,
		quantity: compareObservedRepairAmount(first.quantity, second.quantity),
	}
}

// reportRepairInterpretationObservations reports ordered per-view and total
// serialized-length observations under one diagnostic budget. The existing
// measurement routine owns the accounting semantics. Views are not profiles;
// no native work, physical storage, or interpretation support is established.
func reportRepairInterpretationObservations(views []*currentLocalView, bounds repairInterpretationObservationBounds) ([]repairInterpretationObservation, repairInterpretationObservation, error) {
	if len(views) == 0 {
		return nil, repairInterpretationObservation{}, errRepairInterpretationObservation
	}
	var parts []repairInterpretationObservation
	var total repairInterpretationObservation
	for _, view := range views {
		part, err := measureRepairInterpretationObservations([]*currentLocalView{view}, bounds)
		if err != nil {
			return nil, repairInterpretationObservation{}, err
		}
		parts = append(parts, part)
		total.recordVisits += part.recordVisits
		total.keyBytes += part.keyBytes
		total.materialBytes += part.materialBytes
		bounds.recordVisits -= part.recordVisits
		bounds.serializedBytes -= part.keyBytes + part.materialBytes
	}
	return parts, total, nil
}
