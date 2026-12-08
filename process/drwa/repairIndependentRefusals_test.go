package drwa

import (
	"errors"
	"math/big"
	"testing"

	"github.com/multiversx/mx-chain-core-go/core"
	"github.com/stretchr/testify/require"
)

// All values below are detached synthetic observations, never native evidence.
func TestRepairAffectedSetAvailabilityAndExtra(t *testing.T) {
	empty := []repairAffectedToken{}
	one := []repairAffectedToken{{"alpha", "OPEN", false}}
	two := []repairAffectedToken{{"alpha", "OPEN", false}, {"beta", "OPEN", false}}
	for _, tc := range []struct {
		name               string
		expected, observed []repairAffectedToken
	}{
		{"expected unavailable", nil, empty},
		{"observed unavailable", empty, nil},
		{"extra observed", one, two},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got, err := observeRepairAffectedSet(tc.expected, tc.observed, 2)
			require.ErrorIs(t, err, errRepairConstructionObservation)
			require.Nil(t, got)
		})
	}
}

func TestRepairRepresentationIndependentReferences(t *testing.T) {
	for _, manifest := range []bool{true, false} {
		name := "dependency only"
		if manifest {
			name = "manifest only"
		}
		t.Run(name, func(t *testing.T) {
			a, b := syntheticRepairBusinessObservation(), syntheticRepairBusinessObservation()
			a.manifest = LocalDependencyReference{Kind: []byte("manifest"), ID: []byte("alpha"), Version: []byte("one"), Hash: []byte("first")}
			b.manifest = LocalDependencyReference{Kind: []byte("manifest"), ID: []byte("alpha"), Version: []byte("one"), Hash: []byte("first")}
			a.dependencies = []LocalDependencyReference{{Kind: []byte("dependency"), ID: []byte("beta"), Version: []byte("one"), Hash: []byte("first")}}
			b.dependencies = []LocalDependencyReference{{Kind: []byte("dependency"), ID: []byte("beta"), Version: []byte("one"), Hash: []byte("first")}}
			want := repairCEBRepresentationObservation{
				business: repairCEBBusinessObservation{true, true, true, true, true, true, true, true, true},
				epoch:    true, metadataSchema: true, gasProfile: true, commitments: true,
				manifest: repairReferenceObservation{1, 1, 1}, references: repairReferenceObservation{3, 3, 2},
			}
			if manifest {
				b.manifest.Hash = []byte("second")
				want.manifest.matched = 0
			} else {
				b.dependencies[0].Hash = []byte("second")
			}
			for _, pair := range [][2]*cebBody{{a, b}, {b, a}} {
				got, err := observeRepairCEBRepresentation(pair[0], pair[1])
				require.NoError(t, err)
				require.Equal(t, want, got)
			}
		})
	}
}

func TestRepairPositionIndependentIdentity(t *testing.T) {
	for _, tc := range []struct {
		name, a, b string
		family     core.ESDTType
		want       repairPositionReport
	}{
		{"empty tokens", "", "", core.Fungible, repairPositionReport{false, true, true}},
		{"different token", "alpha", "beta", core.Fungible, repairPositionReport{false, true, true}},
		{"different family", "alpha", "alpha", core.NonFungible, repairPositionReport{true, false, true}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			a := &initializedPositionState{token: []byte(tc.a), family: core.Fungible, quantity: big.NewInt(7)}
			b := &initializedPositionState{token: []byte(tc.b), family: tc.family, quantity: big.NewInt(7)}
			require.Equal(t, tc.want, reportRepairPosition(a, b))
		})
	}
}

func TestRepairIndependentOwnerAndContinuationDimensions(t *testing.T) {
	owner := &repairOwnerPlanObservation{"owner", "fence", "plan"}
	require.Equal(t, repairOwnerPlanComparison{false, true, true}, compareRepairOwnerPlan(owner, &repairOwnerPlanObservation{"other", "fence", "plan"}))
	require.Equal(t, repairOwnerPlanComparison{true, true, false}, compareRepairOwnerPlan(owner, &repairOwnerPlanObservation{"owner", "fence", "other"}))
	expected := &repairContinuationObservation{"OPEN", "EXECUTED", "predecessor", "owner", "entitlement", true}
	for _, tc := range []struct {
		name string
		edit func(*repairContinuationObservation)
		want repairContinuationComparison
	}{
		{"source class", func(x *repairContinuationObservation) { x.sourceClass = "WIND_DOWN" }, repairContinuationComparison{false, true, true, true, true, true}},
		{"outcome", func(x *repairContinuationObservation) { x.outcome = "CANCELLED" }, repairContinuationComparison{true, false, true, true, true, true}},
		{"predecessor", func(x *repairContinuationObservation) { x.predecessor = "other" }, repairContinuationComparison{true, true, false, true, true, true}},
		{"action owner", func(x *repairContinuationObservation) { x.actionOwner = "other" }, repairContinuationComparison{true, true, true, false, true, true}},
		{"entitlement same consumption", func(x *repairContinuationObservation) { x.entitlement = "other" }, repairContinuationComparison{true, true, true, true, false, false}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			observed := *expected
			tc.edit(&observed)
			require.Equal(t, tc.want, compareRepairContinuation(expected, &observed))
		})
	}
}

func TestRepairReleaseIndependentRefusals(t *testing.T) {
	meta := core.MetachainShardId
	roster := []uint32{meta, 0, 1}
	tuple := repairReleaseTuple{"release", "network", "gas", "schema"}
	actual := []repairReleaseMemberObservation{{meta, tuple}, {0, tuple}, {1, tuple}}
	for _, tc := range []struct {
		name   string
		roster []uint32
		tuple  repairReleaseTuple
		actual []repairReleaseMemberObservation
	}{
		{"unavailable observation", roster, tuple, nil},
		{"roster one over walk bound", []uint32{meta, 0, 1, 2}, tuple, actual},
		{"duplicate shard", []uint32{meta, 0, 0}, tuple, actual[:2]},
		{"unrostered member", roster[:2], tuple, actual},
		{"empty release", roster, repairReleaseTuple{"", "network", "gas", "schema"}, actual},
		{"empty network", roster, repairReleaseTuple{"release", "", "gas", "schema"}, actual},
		{"empty gas", roster, repairReleaseTuple{"release", "network", "", "schema"}, actual},
		{"empty schema", roster, repairReleaseTuple{"release", "network", "gas", ""}, actual},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got, err := compareRepairReleaseMembers(tc.roster, tc.tuple, tc.actual, 3)
			require.ErrorIs(t, err, errRepairConstructionObservation)
			require.Nil(t, got)
		})
	}
	// A refused over-limit observation must not allocate the diagnostic walk.
	over := append(append([]repairReleaseMemberObservation(nil), actual...), repairReleaseMemberObservation{2, tuple})
	var got []repairReleaseMemberComparison
	var err error
	allocs := testing.AllocsPerRun(50, func() { got, err = compareRepairReleaseMembers(roster, tuple, over, 3) })
	require.ErrorIs(t, err, errRepairConstructionObservation)
	require.Nil(t, got)
	require.Zero(t, allocs)
	for _, tc := range []struct {
		name  string
		tuple repairReleaseTuple
		want  repairReleaseMemberComparison
	}{
		{"release", repairReleaseTuple{"other", "network", "gas", "schema"}, repairReleaseMemberComparison{0, true, false, true, true, true}},
		{"network", repairReleaseTuple{"release", "other", "gas", "schema"}, repairReleaseMemberComparison{0, true, true, false, true, true}},
		{"schema", repairReleaseTuple{"release", "network", "gas", "other"}, repairReleaseMemberComparison{0, true, true, true, true, false}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			observation := append([]repairReleaseMemberObservation(nil), actual...)
			observation[1].tuple = tc.tuple
			got, err := compareRepairReleaseMembers(roster, tuple, observation, 3)
			require.NoError(t, err)
			require.Equal(t, []repairReleaseMemberComparison{{meta, true, true, true, true, true}, tc.want, {1, true, true, true, true, true}}, got)
		})
	}
}

type repairIndependentReadFunc func(string, repairMeaningSubject) ([]byte, error)

func (fn repairIndependentReadFunc) readRepairMeaning(profile string, subject repairMeaningSubject) ([]byte, error) {
	return fn(profile, subject)
}

func TestRepairMeaningWalkIsolatedRefusals(t *testing.T) {
	pair := repairMeaningPair{repairMeaningSubject{"current CEB", "alpha"}, "original", "candidate"}
	available := repairIndependentReadFunc(func(string, repairMeaningSubject) ([]byte, error) { return []byte("meaning"), nil })
	for _, tc := range []struct {
		name  string
		pairs []repairMeaningPair
		bound uint64
	}{
		{"one over bound", []repairMeaningPair{pair, {repairMeaningSubject{"current CEB", "beta"}, "original", "candidate"}}, 1},
		{"empty category only", []repairMeaningPair{{repairMeaningSubject{"", "alpha"}, "original", "candidate"}}, 1},
		{"empty original only", []repairMeaningPair{{pair.subject, "", "candidate"}}, 1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got, err := observeRepairMeanings(available, tc.pairs, tc.bound)
			require.ErrorIs(t, err, errRepairConstructionObservation)
			require.Nil(t, got)
		})
	}
	for _, tc := range []struct {
		name, profile string
		meaning       []byte
		err           error
	}{
		{"original bytes and error", "original", []byte("meaning"), errors.New("read failed")},
		{"original nil without error", "original", nil, nil},
		{"candidate nil without error", "candidate", nil, nil},
		{"candidate bytes and error", "candidate", []byte("meaning"), errors.New("read failed")},
	} {
		t.Run(tc.name, func(t *testing.T) {
			supplier := repairIndependentReadFunc(func(profile string, _ repairMeaningSubject) ([]byte, error) {
				if profile == tc.profile {
					return tc.meaning, tc.err
				}
				return []byte("meaning"), nil
			})
			got, err := observeRepairMeanings(supplier, []repairMeaningPair{pair}, 1)
			require.ErrorIs(t, err, errRepairConstructionObservation)
			require.Nil(t, got)
		})
	}
}

func repairEmptyCensus() []repairCategoryInventory {
	return []repairCategoryInventory{{category: "current CEB"}, {category: "prepared CEB"}, {category: "decision/certificate"}, {category: "pending effect"}, {category: "pricing/funding"}, {category: "restriction"}, {category: "replay/continuation"}, {category: "terminal"}}
}

func TestRepairCensusIsolatedRefusals(t *testing.T) {
	inventory := repairEmptyCensus()
	got, err := observeRepairCategoryInventory(append(repairEmptyCensus(), repairCategoryInventory{category: "extra"}))
	require.ErrorIs(t, err, errRepairConstructionObservation)
	require.Nil(t, got)
	report, err := observeRepairInventory(nil, inventory, 0)
	require.ErrorIs(t, err, errRepairConstructionObservation)
	require.Zero(t, report)
	pair := repairMeaningPair{repairMeaningSubject{"current CEB", "alpha"}, "original", "candidate"}
	available := repairIndependentReadFunc(func(string, repairMeaningSubject) ([]byte, error) { return []byte("meaning"), nil })
	for _, tc := range []struct {
		name  string
		pairs []repairMeaningPair
	}{
		{"both empty subject identity", []repairMeaningPair{{repairMeaningSubject{"current CEB", ""}, "original", "candidate"}}},
		{"both empty original", []repairMeaningPair{{pair.subject, "", "candidate"}}},
		{"both empty candidate", []repairMeaningPair{{pair.subject, "original", ""}}},
		{"both duplicate", []repairMeaningPair{pair, pair}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			a, b := repairEmptyCensus(), repairEmptyCensus()
			a[0].pairs = append([]repairMeaningPair(nil), tc.pairs...)
			b[0].pairs = append([]repairMeaningPair(nil), tc.pairs...)
			report, err := observeIndependentRepairInventory(available, available, a, b, 2)
			require.ErrorIs(t, err, errRepairConstructionObservation)
			require.Zero(t, report)
		})
	}
	for _, tc := range []struct {
		name               string
		expected, observed []repairCategoryInventory
	}{
		{"invalid expected only", inventory[:7], inventory},
		{"invalid observed only", inventory, inventory[:7]},
	} {
		t.Run(tc.name, func(t *testing.T) {
			report, err := observeIndependentRepairInventory(available, available, tc.expected, tc.observed, 2)
			require.ErrorIs(t, err, errRepairConstructionObservation)
			require.Zero(t, report)
		})
	}
	a, b := repairEmptyCensus(), repairEmptyCensus()
	a[0].pairs = []repairMeaningPair{pair}
	extra := repairMeaningPair{repairMeaningSubject{"current CEB", "beta"}, "original", "candidate"}
	b[0].pairs = []repairMeaningPair{pair, extra}
	report, err = observeIndependentRepairInventory(available, available, a, b, 2)
	require.ErrorIs(t, err, errRepairConstructionObservation)
	require.Zero(t, report)
}

func TestRepairIndependentMeaningReadFailuresAndBuffer(t *testing.T) {
	pair := repairMeaningPair{repairMeaningSubject{"current CEB", "alpha"}, "original", "candidate"}
	a, b := repairEmptyCensus(), repairEmptyCensus()
	a[0].pairs = []repairMeaningPair{pair}
	b[0].pairs = []repairMeaningPair{pair}
	available := repairIndependentReadFunc(func(string, repairMeaningSubject) ([]byte, error) { return []byte("alpha"), nil })
	for _, tc := range []struct {
		name, profile string
		reference     bool
		meaning       []byte
		err           error
	}{
		{"reference bytes and error", "original", true, []byte("alpha"), errors.New("read failed")},
		{"reference nil without error", "original", true, nil, nil},
		{"candidate nil without error", "candidate", false, nil, nil},
		{"candidate bytes and error", "candidate", false, []byte("alpha"), errors.New("read failed")},
		{"original nil without error", "original", false, nil, nil},
		{"original bytes and error", "original", false, []byte("alpha"), errors.New("read failed")},
	} {
		t.Run(tc.name, func(t *testing.T) {
			fault := repairIndependentReadFunc(func(profile string, _ repairMeaningSubject) ([]byte, error) {
				if profile == tc.profile {
					return tc.meaning, tc.err
				}
				return []byte("alpha"), nil
			})
			ref, actual := available, fault
			if tc.reference {
				ref, actual = fault, available
			}
			report, err := observeIndependentRepairInventory(ref, actual, a, b, 1)
			require.ErrorIs(t, err, errRepairConstructionObservation)
			require.Zero(t, report)
		})
	}
	shared := &repairFixtureMeaningSupplier{byKey: map[repairFixtureMeaningKey][]byte{
		{pair.original, pair.subject}:  []byte("alpha"),
		{pair.candidate, pair.subject}: []byte("bravo"),
	}}
	report, err := observeIndependentRepairInventory(shared, shared, a, b, 1)
	require.NoError(t, err)
	require.Equal(t, []repairMeaningObservation{{pair, false}}, report.meanings)
	beforeWrong := repairIndependentReadFunc(func(profile string, _ repairMeaningSubject) ([]byte, error) {
		if profile == pair.original {
			return []byte("bravo"), nil
		}
		return []byte("alpha"), nil
	})
	report, err = observeIndependentRepairInventory(available, beforeWrong, a, b, 1)
	require.NoError(t, err)
	require.Equal(t, []repairMeaningObservation{{pair, false}}, report.meanings)
}

func TestRepairResourceSharedBudgetRefusals(t *testing.T) {
	first := &currentLocalView{keys: [][]byte{[]byte("a"), []byte("bbb")}, materials: [][]byte{[]byte("four"), []byte("xy")}}
	second := &currentLocalView{keys: [][]byte{[]byte("cc")}, materials: [][]byte{[]byte("three")}}
	empty := &currentLocalView{}
	got, err := measureRepairInterpretationObservations([]*currentLocalView{empty}, repairInterpretationObservationBounds{3, 17})
	require.ErrorIs(t, err, errRepairInterpretationObservation)
	require.Zero(t, got)
	for _, tc := range []struct {
		name   string
		views  []*currentLocalView
		bounds repairInterpretationObservationBounds
	}{
		{"empty view", []*currentLocalView{empty}, repairInterpretationObservationBounds{3, 17}},
		{"empty after valid", []*currentLocalView{first, empty}, repairInterpretationObservationBounds{3, 17}},
		{"shared record budget", []*currentLocalView{first, second}, repairInterpretationObservationBounds{2, 17}},
		{"shared byte budget", []*currentLocalView{first, second}, repairInterpretationObservationBounds{3, 12}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			parts, total, err := reportRepairInterpretationObservations(tc.views, tc.bounds)
			require.ErrorIs(t, err, errRepairInterpretationObservation)
			require.Nil(t, parts)
			require.Zero(t, total)
		})
	}
}
