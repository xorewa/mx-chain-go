package drwa

import (
	"bytes"
	"errors"
)

// repairLifecycleExpectation is a D04 construction oracle (Part A §14).
// Its result is an expected observation, not a lifecycle writer, authority,
// readiness decision, or permission to execute.
type repairLifecycleExpectation struct {
	closedLifecycle                                       string
	liveMigration, retainWindDown, finishFixedActionFirst bool
}

var errRepairConstructionObservation = errors.New("DRWA repair construction observation unavailable")

func expectedRepairLifecycle(source string, fixedActionInProgress bool) (repairLifecycleExpectation, error) {
	switch source {
	case "SETUP", "SETUP_SEALED", "OPEN", "REQUALIFYING":
		return repairLifecycleExpectation{"REQUALIFYING", true, false, fixedActionInProgress}, nil
	case "WIND_DOWN", "WIND_DOWN_SEALED":
		return repairLifecycleExpectation{source, true, true, fixedActionInProgress}, nil
	case "RETIRED":
		return repairLifecycleExpectation{closedLifecycle: source}, nil
	default:
		return repairLifecycleExpectation{}, errRepairConstructionObservation
	}
}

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

type repairMeaningObservation struct {
	pair  repairMeaningPair
	equal bool
}

// observeRepairMeanings compares required subjects, in caller-provided order,
// without selecting support or dropping an interpretation. The explicit walk
// bound is diagnostic only, supplied by the measuring owner. The independent
// record/resource and actual last-use proofs remain separate.
func observeRepairMeanings(supplier repairMeaningSupplier, pairs []repairMeaningPair, maxObservations uint64) ([]repairMeaningObservation, error) {
	if supplier == nil || len(pairs) == 0 || uint64(len(pairs)) > maxObservations {
		return nil, errRepairConstructionObservation
	}
	out := make([]repairMeaningObservation, 0, len(pairs))
	for _, pair := range pairs {
		if pair.subject.category == "" || pair.subject.identity == "" || pair.original == "" || pair.candidate == "" {
			return nil, errRepairConstructionObservation
		}
		original, err := supplier.readRepairMeaning(pair.original, pair.subject)
		if err != nil || original == nil {
			return nil, errRepairConstructionObservation
		}
		// The supplier may reuse an ordinary decoding buffer on the next read.
		original = bytes.Clone(original)
		candidate, err := supplier.readRepairMeaning(pair.candidate, pair.subject)
		if err != nil || candidate == nil {
			return nil, errRepairConstructionObservation
		}
		out = append(out, repairMeaningObservation{pair, bytes.Equal(original, candidate)})
	}
	return out, nil
}

// repairScopeExpectation records the normative class/field/mode dimensions
// (Part A §14 L7202–7253). None establishes the required actual defect,
// affected membership, joint authority, current fence or convergence.
type repairScopeExpectation struct {
	technicalClass, closedPlane, technicalField bool
}

func expectedRepairScope(action, mode, field string) repairScopeExpectation {
	out := repairScopeExpectation{
		technicalClass: action == "SAFETY_PROFILE_MIGRATION",
		closedPlane:    mode == "FAIL_SAFE",
	}
	switch field {
	case "network", "profile", "parser", "gas", "static-schema":
		out.technicalField = true
	}
	return out
}

// repairCategoryObservation is an independent coverage count over a supplied
// list, not proof that the owning producer's native subject inventory is
// exhaustive. Explicit zero-subject categories remain visible.
type repairCategoryObservation struct {
	category string
	subjects uint64
}

type repairCategoryInventory struct {
	category string
	pairs    []repairMeaningPair
}

// observeRepairCategoryInventory checks that the supplied inventory reports
// each named D08 category once, including categories with no current subjects.
// It neither derives a native inventory nor grants support; SP2-58 supplies
// authenticated actual membership and last-use evidence at its own stage.
func observeRepairCategoryInventory(inventory []repairCategoryInventory) ([]repairCategoryObservation, error) {
	categories := [...]string{"current CEB", "prepared CEB", "decision/certificate", "pending effect",
		"pricing/funding", "restriction", "replay/continuation", "terminal"}
	if len(inventory) != len(categories) {
		return nil, errRepairConstructionObservation
	}
	counts := make(map[string]uint64, len(inventory))
	for _, entry := range inventory {
		if _, exists := counts[entry.category]; exists {
			return nil, errRepairConstructionObservation
		}
		for _, pair := range entry.pairs {
			if pair.subject.category != entry.category {
				return nil, errRepairConstructionObservation
			}
		}
		counts[entry.category] = uint64(len(entry.pairs))
	}
	out := make([]repairCategoryObservation, 0, len(categories))
	for _, category := range categories {
		count, exists := counts[category]
		if !exists {
			return nil, errRepairConstructionObservation
		}
		out = append(out, repairCategoryObservation{category, count})
	}
	return out, nil
}

// repairInventoryObservation combines the supplied category census and the
// per-subject semantic comparisons. It conveys no admission or readiness bit.
type repairInventoryObservation struct {
	categories []repairCategoryObservation
	meanings   []repairMeaningObservation
}

// observeRepairInventory is the receiving interface for the D08 construction.
// The producer supplies the full required inventory, including any explicitly
// empty category, and the comparison pair for each retained meaning. This
// uses a caller-provided diagnostic walk bound, not a support limit. Whether
// that inventory is actually exhaustive, lawfully retained and safe under
// the selected release is the separate producer and qualification contract.
func observeRepairInventory(supplier repairMeaningSupplier, inventory []repairCategoryInventory, maxObservations uint64) (repairInventoryObservation, error) {
	categories, err := observeRepairCategoryInventory(inventory)
	if err != nil || supplier == nil {
		return repairInventoryObservation{}, errRepairConstructionObservation
	}
	remaining := maxObservations
	for _, category := range categories {
		if category.subjects > remaining {
			return repairInventoryObservation{}, errRepairConstructionObservation
		}
		remaining -= category.subjects
	}
	var meanings []repairMeaningObservation
	for _, category := range categories {
		if category.subjects == 0 {
			continue
		}
		for _, entry := range inventory {
			if entry.category != category.category {
				continue
			}
			observed, err := observeRepairMeanings(supplier, entry.pairs, category.subjects)
			if err != nil {
				return repairInventoryObservation{}, err
			}
			meanings = append(meanings, observed...)
			break
		}
	}
	return repairInventoryObservation{categories, meanings}, nil
}
