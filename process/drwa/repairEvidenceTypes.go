package drwa

import "errors"

var errRepairConstructionObservation = errors.New("DRWA repair construction observation unavailable")

// repairMeaningSubject identifies one semantic observation, not an on-chain
// key or a new wire format. The owning producer determines the exact local
// object and its independently qualified interpretation.
type repairMeaningSubject struct {
	category, identity string
}

// repairMeaningPair associates one required meaning with the two
// interpretations to be compared. Interpretations are opaque owner-provided
// identities; there is no fixed supported-profile count or slot allocation.
type repairMeaningPair struct {
	subject             repairMeaningSubject
	original, candidate string
}

// repairMeaningSupplier is the read-only construction seam for D04/D08.
// A supplier projects the same named subject under a specific interpretation
// into independently comparable meaning. Nil is unavailable; an explicitly
// observed empty projection is distinct. Authentication, exact subject
// membership, interpretation qualification and last-use remain the caller's
// owning contracts, not properties established by this interface.
type repairMeaningSupplier interface {
	readRepairMeaning(interpretation string, subject repairMeaningSubject) ([]byte, error)
}

type repairCategoryInventory struct {
	category string
	pairs    []repairMeaningPair
}
