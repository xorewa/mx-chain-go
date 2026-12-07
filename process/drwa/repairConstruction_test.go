package drwa

import (
	"errors"
	"testing"

	"github.com/stretchr/testify/require"
)

// Independent expected rows are transcribed from Part A §14 L7210–7237.
// No fixture is an executable migration or authority certificate.
func TestRepairConstructionExpectedLifecycle(t *testing.T) {
	for _, tc := range []struct {
		source, want        string
		migration, windDown bool
	}{
		{"SETUP", "REQUALIFYING", true, false},
		{"SETUP_SEALED", "REQUALIFYING", true, false},
		{"OPEN", "REQUALIFYING", true, false},
		{"REQUALIFYING", "REQUALIFYING", true, false},
		{"WIND_DOWN", "WIND_DOWN", true, true},
		{"WIND_DOWN_SEALED", "WIND_DOWN_SEALED", true, true},
		{"RETIRED", "RETIRED", false, false},
	} {
		for _, fixed := range []bool{false, true} {
			got, err := expectedRepairLifecycle(tc.source, fixed)
			require.NoError(t, err)
			require.Equal(t, repairLifecycleExpectation{tc.want, tc.migration, tc.windDown, tc.migration && fixed}, got)
		}
	}
	got, err := expectedRepairLifecycle("", false)
	require.ErrorIs(t, err, errRepairConstructionObservation)
	require.Equal(t, repairLifecycleExpectation{}, got)
}

type repairFixtureMeaningKey struct {
	profile string
	subject repairMeaningSubject
}

// Test-scoped supplier: each value is just an independent display/semantic
// label, not a real protocol object, proof or proposed codec.
type repairFixtureMeaningSupplier struct {
	byKey  map[repairFixtureMeaningKey][]byte
	buffer []byte
}

func (s *repairFixtureMeaningSupplier) readRepairMeaning(profile string, subject repairMeaningSubject) ([]byte, error) {
	label, ok := s.byKey[repairFixtureMeaningKey{profile, subject}]
	if !ok {
		return nil, errors.New("fixture observation absent")
	}
	s.buffer = append(s.buffer[:0], label...)
	if len(label) == 0 {
		return []byte{}, nil
	}
	return s.buffer, nil
}

func TestRepairConstructionIndependentInterpretationRoles(t *testing.T) {
	// All eight categories in A7151–7162 plus the D04 protected meanings.
	// The three named roles are required by this fixture, not a parser limit.
	categories := []string{
		"current CEB", "prepared CEB", "decision/certificate", "pending effect",
		"pricing/funding", "restriction", "replay/continuation", "terminal",
		"holder policy", "programme authority", "supply cap", "transfer mode",
		"closure plan", "capability", "owner/fence", "original predecessor/outcome", "continuation entitlement",
	}
	s := &repairFixtureMeaningSupplier{byKey: make(map[repairFixtureMeaningKey][]byte)}
	var pairs []repairMeaningPair
	var expected []repairMeaningObservation
	for _, category := range categories {
		for _, profile := range []string{"older retained", "active retained"} {
			subject := repairMeaningSubject{category, profile + " subject"}
			pair := repairMeaningPair{subject, profile, "repair candidate"}
			label := []byte(category + " meaning")
			s.byKey[repairFixtureMeaningKey{profile, subject}] = label
			s.byKey[repairFixtureMeaningKey{"repair candidate", subject}] = append([]byte(nil), label...)
			pairs = append(pairs, pair)
			expected = append(expected, repairMeaningObservation{pair, true})
		}
	}
	// An independent nominal comparison with a different display meaning
	// establishes that the oracle reports an observation rather than approval.
	subject := repairMeaningSubject{"display observation", "example"}
	pair := repairMeaningPair{subject, "before", "after"}
	s.byKey[repairFixtureMeaningKey{"before", subject}] = []byte("alpha")
	s.byKey[repairFixtureMeaningKey{"after", subject}] = []byte("bravo")
	pairs = append(pairs, pair)
	expected = append(expected, repairMeaningObservation{pair, false})

	got, err := observeRepairMeanings(s, pairs, uint64(len(pairs)))
	require.NoError(t, err)
	require.Equal(t, expected, got)
	// Explicitly empty ordinary display text is an available observation.
	empty := repairMeaningSubject{"display observation", "empty label"}
	s.byKey[repairFixtureMeaningKey{"before", empty}] = []byte{}
	s.byKey[repairFixtureMeaningKey{"after", empty}] = []byte{}
	pair = repairMeaningPair{empty, "before", "after"}
	got, err = observeRepairMeanings(s, []repairMeaningPair{pair}, 1)
	require.NoError(t, err)
	require.Equal(t, []repairMeaningObservation{{pair, true}}, got)
}

func TestRepairConstructionUnavailableObservation(t *testing.T) {
	subject := repairMeaningSubject{"display observation", "example"}
	pair := repairMeaningPair{subject, "before", "after"}
	s := &repairFixtureMeaningSupplier{byKey: map[repairFixtureMeaningKey][]byte{}}
	for _, tc := range []struct {
		supplier repairMeaningSupplier
		pairs    []repairMeaningPair
		bound    uint64
	}{
		{nil, []repairMeaningPair{pair}, 1},
		{s, nil, 1},
		{s, []repairMeaningPair{pair}, 0},
		{s, []repairMeaningPair{{}}, 1},
		{s, []repairMeaningPair{pair}, 1},
	} {
		got, err := observeRepairMeanings(tc.supplier, tc.pairs, tc.bound)
		require.ErrorIs(t, err, errRepairConstructionObservation)
		require.Nil(t, got)
	}
	s.byKey[repairFixtureMeaningKey{"before", subject}] = []byte("available")
	got, err := observeRepairMeanings(s, []repairMeaningPair{pair}, 1)
	require.ErrorIs(t, err, errRepairConstructionObservation)
	require.Nil(t, got)
}

func TestRepairConstructionTechnicalScopeDimensions(t *testing.T) {
	// Independent specification table: A7228–7235. This is a data-only
	// field classification, never an operation request or a native guard.
	fields := []struct {
		name      string
		technical bool
	}{
		{"network", true}, {"profile", true}, {"parser", true}, {"gas", true}, {"static-schema", true},
		{"holder policy", false}, {"programme authority", false}, {"supply cap", false},
		{"transfer mode", false}, {"closure plan", false}, {"capability", false},
		{"owner/fence", false}, {"terminal", false}, {"original predecessor/outcome", false},
		{"continuation entitlement", false},
	}
	for _, field := range fields {
		for _, action := range []string{"SAFETY_PROFILE_MIGRATION", "routine programme migration"} {
			for _, plane := range []string{"FAIL_SAFE", "NORMAL"} {
				want := repairScopeExpectation{action == "SAFETY_PROFILE_MIGRATION", plane == "FAIL_SAFE", field.technical}
				require.Equal(t, want, expectedRepairScope(action, plane, field.name))
			}
		}
	}
}

func TestRepairConstructionD08CategoryInventory(t *testing.T) {
	independent := []string{"current CEB", "prepared CEB", "decision/certificate", "pending effect",
		"pricing/funding", "restriction", "replay/continuation", "terminal"}
	var inventory []repairCategoryInventory
	var expected []repairCategoryObservation
	for i, name := range independent {
		entry := repairCategoryInventory{category: name}
		for n := 0; n < i; n++ {
			entry.pairs = append(entry.pairs, repairMeaningPair{subject: repairMeaningSubject{name, "observed label"}})
		}
		inventory = append([]repairCategoryInventory{entry}, inventory...)
		expected = append(expected, repairCategoryObservation{name, uint64(i)})
	}
	got, err := observeRepairCategoryInventory(inventory)
	require.NoError(t, err)
	require.Equal(t, expected, got)
	got, err = observeRepairCategoryInventory(inventory[1:])
	require.ErrorIs(t, err, errRepairConstructionObservation)
	require.Nil(t, got)
	duplicate := append([]repairCategoryInventory(nil), inventory...)
	duplicate[0] = duplicate[1]
	got, err = observeRepairCategoryInventory(duplicate)
	require.ErrorIs(t, err, errRepairConstructionObservation)
	require.Nil(t, got)
	different := append([]repairCategoryInventory(nil), inventory...)
	different[0] = repairCategoryInventory{category: "ordinary label"}
	got, err = observeRepairCategoryInventory(different)
	require.ErrorIs(t, err, errRepairConstructionObservation)
	require.Nil(t, got)
	other := append([]repairCategoryInventory(nil), inventory...)
	other[0] = repairCategoryInventory{category: inventory[0].category,
		pairs: []repairMeaningPair{{subject: repairMeaningSubject{category: "ordinary label"}}}}
	got, err = observeRepairCategoryInventory(other)
	require.ErrorIs(t, err, errRepairConstructionObservation)
	require.Nil(t, got)
}

func TestRepairConstructionInventoryConsumer(t *testing.T) {
	// The fixture supplier represents an unaffected retained interpretation,
	// an active interpretation with required meaning, and a candidate repair.
	// The old retained role stays separate; this is not a parser count.
	supplier := &repairFixtureMeaningSupplier{byKey: map[repairFixtureMeaningKey][]byte{}}
	independent := []string{"current CEB", "prepared CEB", "decision/certificate", "pending effect",
		"pricing/funding", "restriction", "replay/continuation", "terminal"}
	var inventory []repairCategoryInventory
	var categoryExpected []repairCategoryObservation
	var expected []repairMeaningObservation
	for _, category := range independent {
		entry := repairCategoryInventory{category: category}
		for _, role := range []string{"older retained", "active retained"} {
			subject := repairMeaningSubject{category, role}
			target := role
			if role == "active retained" {
				target = "repair candidate"
			}
			pair := repairMeaningPair{subject, role, target}
			label := []byte(category + " independently observed meaning")
			supplier.byKey[repairFixtureMeaningKey{role, subject}] = label
			supplier.byKey[repairFixtureMeaningKey{target, subject}] = label
			entry.pairs = append(entry.pairs, pair)
			expected = append(expected, repairMeaningObservation{pair, true})
		}
		inventory = append([]repairCategoryInventory{entry}, inventory...)
		categoryExpected = append(categoryExpected, repairCategoryObservation{category, 2})
	}
	got, err := observeRepairInventory(supplier, inventory, 16)
	require.NoError(t, err)
	require.Equal(t, repairInventoryObservation{categoryExpected, expected}, got)
	got, err = observeRepairInventory(supplier, inventory, 15)
	require.ErrorIs(t, err, errRepairConstructionObservation)
	require.Equal(t, repairInventoryObservation{}, got)
	got, err = observeRepairInventory(nil, inventory, 16)
	require.ErrorIs(t, err, errRepairConstructionObservation)
	require.Equal(t, repairInventoryObservation{}, got)
	got, err = observeRepairInventory(supplier, inventory[1:], 16)
	require.ErrorIs(t, err, errRepairConstructionObservation)
	require.Equal(t, repairInventoryObservation{}, got)

	// An explicitly empty category is distinguishable from an omitted one.
	emptyCategory := inventory[0]
	inventory[0].pairs = nil
	got, err = observeRepairInventory(supplier, inventory, 14)
	require.NoError(t, err)
	require.Equal(t, uint64(0), got.categories[7].subjects)
	require.Equal(t, expected[:14], got.meanings)
	inventory[0] = emptyCategory
	// An unavailable observation results in no complete report.
	subject := inventory[0].pairs[0].subject
	delete(supplier.byKey, repairFixtureMeaningKey{"older retained", subject})
	got, err = observeRepairInventory(supplier, inventory, 16)
	require.ErrorIs(t, err, errRepairConstructionObservation)
	require.Equal(t, repairInventoryObservation{}, got)
}
