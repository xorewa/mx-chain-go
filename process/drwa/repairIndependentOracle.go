package drwa

import (
	"bytes"

	"github.com/multiversx/mx-chain-core-go/core/check"
)

// repairAffectedToken is a detached observation at the same evaluated
// accounting point. Membership must come from the defect and consumer
// evidence, not the profile label. No state transition is performed.
type repairAffectedToken struct {
	token, lifecycle string
	fixedAction      bool
}

type repairAffectedExpectation struct {
	token  string
	source string
	state  repairLifecycleExpectation
}

// observeRepairAffectedSet compares independently derived expected and
// observed membership, then constructs the expected closed lifecycle.
// A non-nil empty census is a supplied empty observation, not permission
// to exit FAIL_SAFE. The limit is a measurement input, not a network cap.
func observeRepairAffectedSet(expected, observed []repairAffectedToken, max uint64) ([]repairAffectedExpectation, error) {
	if expected == nil || observed == nil || len(expected) != len(observed) || uint64(len(expected)) > max {
		return nil, errRepairConstructionObservation
	}
	actual := make(map[string]repairAffectedToken, len(observed))
	for _, item := range observed {
		if item.token == "" {
			return nil, errRepairConstructionObservation
		}
		if _, exists := actual[item.token]; exists {
			return nil, errRepairConstructionObservation
		}
		actual[item.token] = item
	}
	out := make([]repairAffectedExpectation, 0, len(expected))
	for _, item := range expected {
		got, exists := actual[item.token]
		if !exists || got != item {
			return nil, errRepairConstructionObservation
		}
		delete(actual, item.token)
		state, err := expectedRepairLifecycle(item.lifecycle, item.fixedAction)
		if err != nil {
			return nil, err
		}
		out = append(out, repairAffectedExpectation{item.token, item.lifecycle, state})
	}
	return out, nil
}

// indexRepairPairs validates the whole supplied census before reading a
// meaning. The pair includes the subject and both required interpretations:
// multiple distinct retained uses need not share one interpretation.
func indexRepairPairs(inventory []repairCategoryInventory, max uint64) ([]repairCategoryObservation, map[repairMeaningPair]struct{}, error) {
	categories, err := observeRepairCategoryInventory(inventory)
	if err != nil {
		return nil, nil, err
	}
	remaining := max
	for _, category := range categories {
		if category.subjects > remaining {
			return nil, nil, errRepairConstructionObservation
		}
		remaining -= category.subjects
	}
	pairs := make(map[repairMeaningPair]struct{})
	for _, entry := range inventory {
		for _, pair := range entry.pairs {
			if pair.subject.identity == "" || pair.original == "" || pair.candidate == "" {
				return nil, nil, errRepairConstructionObservation
			}
			if _, duplicate := pairs[pair]; duplicate {
				return nil, nil, errRepairConstructionObservation
			}
			pairs[pair] = struct{}{}
		}
	}
	return categories, pairs, nil
}

// observeIndependentRepairInventory compares the complete independently
// expected census and the observed census and tests each observed original
// and candidate meaning against the independent expected original. An
// identical pair of wrong observations is not an equivalent observation.
// It supplies observations only; actual membership, provenance, retention,
// readiness and lawful exit remain the appropriate owning contracts.
func observeIndependentRepairInventory(reference, actual repairMeaningSupplier, expected, observed []repairCategoryInventory, max uint64) (repairInventoryObservation, error) {
	var none repairInventoryObservation
	if check.IfNilReflect(reference) || check.IfNilReflect(actual) {
		return none, errRepairConstructionObservation
	}
	categories, needed, err := indexRepairPairs(expected, max)
	if err != nil {
		return none, err
	}
	_, available, err := indexRepairPairs(observed, max)
	if err != nil || len(needed) != len(available) {
		return none, errRepairConstructionObservation
	}
	for pair := range needed {
		if _, exists := available[pair]; !exists {
			return none, errRepairConstructionObservation
		}
	}
	out := repairInventoryObservation{categories: categories}
	for _, category := range categories {
		for _, entry := range expected {
			if entry.category != category.category {
				continue
			}
			for _, pair := range entry.pairs {
				want, err := reference.readRepairMeaning(pair.original, pair.subject)
				if err != nil || want == nil {
					return none, errRepairConstructionObservation
				}
				want = bytes.Clone(want)
				before, err := actual.readRepairMeaning(pair.original, pair.subject)
				if err != nil || before == nil {
					return none, errRepairConstructionObservation
				}
				sameBefore := bytes.Equal(want, before)
				after, err := actual.readRepairMeaning(pair.candidate, pair.subject)
				if err != nil || after == nil {
					return none, errRepairConstructionObservation
				}
				out.meanings = append(out.meanings, repairMeaningObservation{pair, sameBefore && bytes.Equal(want, after)})
			}
			break
		}
	}
	return out, nil
}
