package drwa

import (
	"testing"

	"github.com/multiversx/mx-chain-core-go/core"
	"github.com/stretchr/testify/require"
)

func TestRepairIndependentPhaseEvidence(t *testing.T) {
	// Independent expected fixture from Part A 11142, 773–784, 7204–7248.
	// In-process synthetic diagnostics only: not a proof or positive admission.
	for _, tc := range []struct {
		phase string
		want  []string
	}{
		{"SAFETY_PROFILE_MIGRATION", []string{"actual defect and affected membership", "declared compatibility edge", "joint technical authority", "exact proposer, approvers, notice and cancellation", "current owner and fence", "fixed action plan", "protected business and terminal meanings", "closed convergence"}},
		{"FAIL_SAFE exit", []string{"qualified native release", "network governance authorization", "resolved native/profile repair", "all required meanings retained", "distinguish serviceable unrelated pending effects", "exact release tuple and every shard plus metachain ACK", "atomic support-role transition"}},
		{"closed continuation", []string{"original source class and outcome", "original predecessor and action owner", "single-use entitlement", "current scoped authority", "current epoch", "convergence", "NORMAL", "restrictions"}},
	} {
		t.Run(tc.phase, func(t *testing.T) {
			actual, err := repairPhaseEvidence(tc.phase)
			require.NoError(t, err)
			require.Equal(t, tc.want, actual)
		})
	}
	got, err := repairPhaseEvidence("unrecognized")
	require.ErrorIs(t, err, errRepairConstructionObservation)
	require.Nil(t, got)
}

func TestRepairIndependentOwnerPlanObservations(t *testing.T) {
	expected := &repairOwnerPlanObservation{"owner", "fence", "fixed plan"}
	require.Equal(t, repairOwnerPlanComparison{true, true, true}, compareRepairOwnerPlan(expected, &repairOwnerPlanObservation{"owner", "fence", "fixed plan"}))
	require.Equal(t, repairOwnerPlanComparison{true, false, true}, compareRepairOwnerPlan(expected, &repairOwnerPlanObservation{"owner", "other observed fence", "fixed plan"}))
	require.Equal(t, repairOwnerPlanComparison{}, compareRepairOwnerPlan(expected, nil))
	require.Equal(t, repairOwnerPlanComparison{}, compareRepairOwnerPlan(&repairOwnerPlanObservation{}, &repairOwnerPlanObservation{}))
}

func TestRepairIndependentContinuationObservations(t *testing.T) {
	// Labelled synthetic observations, separately created; no on-chain writer.
	for _, outcome := range []string{"EXECUTED", "CANCELLED"} {
		expected := &repairContinuationObservation{"OPEN", outcome, "original predecessor", "original owner", "original entitlement", false}
		actual := &repairContinuationObservation{"OPEN", outcome, "original predecessor", "original owner", "original entitlement", false}
		require.Equal(t, repairContinuationComparison{true, true, true, true, true, true}, compareRepairContinuation(expected, actual))
		expected.consumed, actual.consumed = true, true
		require.Equal(t, repairContinuationComparison{true, true, true, true, true, true}, compareRepairContinuation(expected, actual))
		require.Equal(t, repairContinuationComparison{}, compareRepairContinuation(expected, nil))
	}
	require.Equal(t, repairContinuationComparison{}, compareRepairContinuation(&repairContinuationObservation{}, &repairContinuationObservation{}))
	expected := &repairContinuationObservation{"OPEN", "CANCELLED", "predecessor", "owner", "entitlement", false}
	observed := &repairContinuationObservation{"OPEN", "CANCELLED", "predecessor", "owner", "entitlement", true}
	require.Equal(t, repairContinuationComparison{true, true, true, true, true, false}, compareRepairContinuation(expected, observed))
}

func TestRepairIndependentReleaseMemberObservations(t *testing.T) {
	// Synthetic topology and tuple, independently observed for this fixture;
	// the number of shards and walk budget are not proposed network defaults.
	topology := []uint32{core.MetachainShardId, 0, 1, 2}
	tuple := repairReleaseTuple{"release", "network/profile/parser", "gas", "schema/profile"}
	actual := []repairReleaseMemberObservation{
		{2, repairReleaseTuple{"release", "network/profile/parser", "gas", "schema/profile"}},
		{core.MetachainShardId, repairReleaseTuple{"release", "network/profile/parser", "gas", "schema/profile"}},
		{0, repairReleaseTuple{"release", "network/profile/parser", "gas", "schema/profile"}},
	}
	got, err := compareRepairReleaseMembers(topology, tuple, actual, 4)
	require.NoError(t, err)
	require.Equal(t, []repairReleaseMemberComparison{
		{core.MetachainShardId, true, true, true, true, true},
		{0, true, true, true, true, true},
		{1, false, false, false, false, false},
		{2, true, true, true, true, true},
	}, got)
	// All members are now independently observed; report the one differing
	// representation without declaring readiness or admitting any action.
	actual = append(actual, repairReleaseMemberObservation{1, repairReleaseTuple{"release", "network/profile/parser", "other observed gas", "schema/profile"}})
	got, err = compareRepairReleaseMembers(topology, tuple, actual, 4)
	require.NoError(t, err)
	require.Equal(t, repairReleaseMemberComparison{1, true, true, true, false, true}, got[2])
	_, err = compareRepairReleaseMembers([]uint32{0}, tuple, []repairReleaseMemberObservation{}, 4)
	require.ErrorIs(t, err, errRepairConstructionObservation)
	_, err = compareRepairReleaseMembers(topology, tuple, actual, 3)
	require.ErrorIs(t, err, errRepairConstructionObservation)
	_, err = compareRepairReleaseMembers(topology, repairReleaseTuple{}, actual, 4)
	require.ErrorIs(t, err, errRepairConstructionObservation)
	_, err = compareRepairReleaseMembers(topology, tuple, []repairReleaseMemberObservation{actual[0], actual[0]}, 4)
	require.ErrorIs(t, err, errRepairConstructionObservation)
	_, err = compareRepairReleaseMembers([]uint32{0, 0}, tuple, []repairReleaseMemberObservation{}, 4)
	require.ErrorIs(t, err, errRepairConstructionObservation)
	_, err = compareRepairReleaseMembers([]uint32{0}, tuple, actual, 4)
	require.ErrorIs(t, err, errRepairConstructionObservation)
}

func TestRepairIndependentAvailabilityExpectation(t *testing.T) {
	for _, tc := range []struct{ exit, meanings bool }{{false, false}, {false, true}, {true, false}} {
		require.Equal(t, "NORMAL unavailable plane-wide", repairAvailabilityExpectation(tc.exit, tc.meanings))
	}
	require.Equal(t, "competent support acceptance still required", repairAvailabilityExpectation(true, true))
}
