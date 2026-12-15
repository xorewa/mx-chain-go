package drwa

import (
	"testing"

	"github.com/stretchr/testify/require"
)

func TestRepairIndependentAffectedSet(t *testing.T) {
	// Independent expected lifecycle rows, Part A L7210–7227. Different
	// tokens are detached labels, not deployment identifiers.
	expected := []repairAffectedToken{
		{"alpha", "SETUP", true}, {"beta", "SETUP_SEALED", false},
		{"gamma", "OPEN", true}, {"delta", "REQUALIFYING", false},
		{"epsilon", "WIND_DOWN", true}, {"zeta", "WIND_DOWN_SEALED", false},
		{"eta", "RETIRED", false},
	}
	actual := append([]repairAffectedToken(nil), expected...)
	actual[0], actual[6] = actual[6], actual[0]
	want := []repairAffectedExpectation{
		{"alpha", "SETUP", repairLifecycleExpectation{"REQUALIFYING", true, false, true}},
		{"beta", "SETUP_SEALED", repairLifecycleExpectation{"REQUALIFYING", true, false, false}},
		{"gamma", "OPEN", repairLifecycleExpectation{"REQUALIFYING", true, false, true}},
		{"delta", "REQUALIFYING", repairLifecycleExpectation{"REQUALIFYING", true, false, false}},
		{"epsilon", "WIND_DOWN", repairLifecycleExpectation{"WIND_DOWN", true, true, true}},
		{"zeta", "WIND_DOWN_SEALED", repairLifecycleExpectation{"WIND_DOWN_SEALED", true, true, false}},
		{"eta", "RETIRED", repairLifecycleExpectation{closedLifecycle: "RETIRED"}},
	}
	got, err := observeRepairAffectedSet(expected, actual, 7)
	require.NoError(t, err)
	require.Equal(t, want, got)
	got, err = observeRepairAffectedSet([]repairAffectedToken{}, []repairAffectedToken{}, 0)
	require.NoError(t, err)
	require.Equal(t, []repairAffectedExpectation{}, got)
	for _, tc := range []struct {
		name             string
		expected, actual []repairAffectedToken
		max              uint64
	}{
		{"unavailable expected", nil, actual, 7},
		{"unavailable observed", expected, nil, 7},
		{"missing expected observation", expected, actual[:6], 7},
		{"bound", expected, actual, 6},
		{"unidentified token", []repairAffectedToken{{"", "OPEN", false}}, []repairAffectedToken{{"", "OPEN", false}}, 1},
		{"different token", []repairAffectedToken{{"alpha", "OPEN", false}}, []repairAffectedToken{{"beta", "OPEN", false}}, 1},
		{"different lifecycle", []repairAffectedToken{{"alpha", "OPEN", false}}, []repairAffectedToken{{"alpha", "RETIRED", false}}, 1},
		{"different fixed action", []repairAffectedToken{{"alpha", "OPEN", false}}, []repairAffectedToken{{"alpha", "OPEN", true}}, 1},
		{"duplicate observed", expected[:2], []repairAffectedToken{expected[0], expected[0]}, 2},
		{"duplicate expected", []repairAffectedToken{expected[0], expected[0]}, expected[:2], 2},
		{"unavailable lifecycle", []repairAffectedToken{{"alpha", "", false}}, []repairAffectedToken{{"alpha", "", false}}, 1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got, err := observeRepairAffectedSet(tc.expected, tc.actual, tc.max)
			require.ErrorIs(t, err, errRepairConstructionObservation)
			require.Nil(t, got)
		})
	}
	require.Equal(t, expected[0], actual[6])
}

// Separate labelled reference and observed suppliers. Neither claims
// canonical membership, profile qualification or native authority.
func repairIndependentFixture() ([]repairCategoryInventory, *repairFixtureMeaningSupplier, *repairFixtureMeaningSupplier) {
	reference := &repairFixtureMeaningSupplier{byKey: map[repairFixtureMeaningKey][]byte{}}
	actual := &repairFixtureMeaningSupplier{byKey: map[repairFixtureMeaningKey][]byte{}}
	names := []string{"current CEB", "prepared CEB", "decision/certificate", "pending effect", "pricing/funding", "restriction", "replay/continuation", "terminal"}
	inventory := make([]repairCategoryInventory, 0, len(names))
	for _, name := range names {
		entry := repairCategoryInventory{category: name}
		// Three required interpretation roles, not a parser count. The
		// unrelated older record continues under its original interpretation.
		for _, pair := range []repairMeaningPair{
			{repairMeaningSubject{name, "older retained"}, "old", "old"},
			{repairMeaningSubject{name, "active retained"}, "active", "repair"},
		} {
			meaning := []byte(name + ":" + pair.subject.identity)
			reference.byKey[repairFixtureMeaningKey{pair.original, pair.subject}] = append([]byte(nil), meaning...)
			actual.byKey[repairFixtureMeaningKey{pair.original, pair.subject}] = append([]byte(nil), meaning...)
			actual.byKey[repairFixtureMeaningKey{pair.candidate, pair.subject}] = append([]byte(nil), meaning...)
			entry.pairs = append(entry.pairs, pair)
		}
		inventory = append(inventory, entry)
	}
	return inventory, reference, actual
}

func TestRepairIndependentInventoryMeanings(t *testing.T) {
	expected, reference, actual := repairIndependentFixture()
	observed := append([]repairCategoryInventory(nil), expected...)
	observed[0], observed[7] = observed[7], observed[0]
	got, err := observeIndependentRepairInventory(reference, actual, expected, observed, 16)
	require.NoError(t, err)
	require.Len(t, got.categories, 8)
	require.Len(t, got.meanings, 16)
	for i, entry := range expected {
		require.Equal(t, repairCategoryObservation{entry.category, 2}, got.categories[i])
		for j, pair := range entry.pairs {
			require.Equal(t, repairMeaningObservation{pair, true}, got.meanings[i*2+j])
		}
	}

	// Independently supplied semantics distinguish equal-but-different
	// detached measurements, rather than using agreement as expected truth.
	pair := expected[0].pairs[1]
	oldKey := repairFixtureMeaningKey{pair.original, pair.subject}
	newKey := repairFixtureMeaningKey{pair.candidate, pair.subject}
	actual.byKey[oldKey] = []byte("different measured meaning")
	actual.byKey[newKey] = []byte("different measured meaning")
	got, err = observeIndependentRepairInventory(reference, actual, expected, observed, 16)
	require.NoError(t, err)
	require.Equal(t, repairMeaningObservation{pair, false}, got.meanings[1])
	actual.byKey[oldKey] = append([]byte(nil), reference.byKey[oldKey]...)
	got, err = observeIndependentRepairInventory(reference, actual, expected, observed, 16)
	require.NoError(t, err)
	require.False(t, got.meanings[1].equal)
	actual.byKey[newKey] = append([]byte(nil), reference.byKey[oldKey]...)
	// Explicitly empty semantic observation is not an unavailable source.
	reference.byKey[oldKey], actual.byKey[oldKey], actual.byKey[newKey] = []byte{}, []byte{}, []byte{}
	got, err = observeIndependentRepairInventory(reference, actual, expected, observed, 16)
	require.NoError(t, err)
	require.True(t, got.meanings[1].equal)
	// Independently declared empty terminal category still appears in report.
	expected[7].pairs = nil
	observed[0].pairs = nil
	got, err = observeIndependentRepairInventory(reference, actual, expected, observed, 14)
	require.NoError(t, err)
	require.Equal(t, repairCategoryObservation{"terminal", 0}, got.categories[7])
	require.Len(t, got.meanings, 14)
}

func TestRepairIndependentInventoryAvailability(t *testing.T) {
	for _, name := range []string{
		"missing reference", "missing actual", "missing expected category", "missing actual category", "bound",
		"missing pair", "different interpretation", "duplicate expected pair", "duplicate actual pair",
		"empty identity", "empty original", "empty candidate", "reference unavailable", "original unavailable", "candidate unavailable",
	} {
		t.Run(name, func(t *testing.T) {
			expected, ref, act := repairIndependentFixture()
			observed := append([]repairCategoryInventory(nil), expected...)
			observed[0].pairs = append([]repairMeaningPair(nil), expected[0].pairs...)
			var reference, actual repairMeaningSupplier = ref, act
			pair := expected[0].pairs[1]
			max := uint64(16)
			switch name {
			case "missing reference":
				reference = nil
			case "missing actual":
				actual = nil
			case "missing expected category":
				expected = expected[:7]
			case "missing actual category":
				observed = observed[:7]
			case "bound":
				max = 15
			case "missing pair":
				observed[0].pairs = observed[0].pairs[:1]
			case "different interpretation":
				observed[0].pairs[1].candidate = "other retained"
			case "duplicate expected pair":
				expected[0].pairs[1] = expected[0].pairs[0]
			case "duplicate actual pair":
				observed[0].pairs[1] = observed[0].pairs[0]
			case "empty identity":
				observed[0].pairs[1].subject.identity = ""
			case "empty original":
				observed[0].pairs[1].original = ""
			case "empty candidate":
				observed[0].pairs[1].candidate = ""
			case "reference unavailable":
				delete(ref.byKey, repairFixtureMeaningKey{pair.original, pair.subject})
			case "original unavailable":
				delete(act.byKey, repairFixtureMeaningKey{pair.original, pair.subject})
			case "candidate unavailable":
				delete(act.byKey, repairFixtureMeaningKey{pair.candidate, pair.subject})
			}
			got, err := observeIndependentRepairInventory(reference, actual, expected, observed, max)
			require.ErrorIs(t, err, errRepairConstructionObservation)
			require.Equal(t, repairInventoryObservation{}, got)
		})
	}
}
