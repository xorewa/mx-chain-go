package drwa

import (
	"testing"

	"github.com/stretchr/testify/require"
)

func TestD01ColdMemberObservationRefusals(t *testing.T) {
	want := D01ColdMemberExpectation{SetID: "SYNTHETIC-TEST set", SetVersion: 7,
		MemberID: "SYNTHETIC-TEST member", ContextHash: []byte("SYNTHETIC-TEST evaluated header"),
		OtherControllers: []string{"SYNTHETIC-TEST other controller"}, OtherCustodians: []string{"SYNTHETIC-TEST other custodian"}}
	good := D01ColdMemberObservation{SetID: want.SetID, SetVersion: want.SetVersion, MemberID: want.MemberID,
		ContextHash: want.ContextHash, ControllerID: "SYNTHETIC-TEST cold controller", CustodianID: "SYNTHETIC-TEST cold custodian"}
	require.NoError(t, CheckD01ColdMemberObservations(want, []D01ColdMemberObservation{good}))
	require.ErrorIs(t, verifyD01ColdCondition(nil, want, []D01ColdMemberObservation{good}), ErrD01ColdPolicyUnbound)
	require.ErrorIs(t, verifyD01ColdCondition(&d01ColdPolicyBinding{}, want, []D01ColdMemberObservation{good}), ErrD01ColdPolicyUnbound)
	// A synthetic selected binding exercises the pure predicate only; no
	// production constructor installs either class/purpose selection.
	require.NoError(t, verifyD01ColdCondition(&d01ColdPolicyBinding{selected: true}, want, nil))
	require.NoError(t, verifyD01ColdCondition(&d01ColdPolicyBinding{selected: true, required: true}, want, []D01ColdMemberObservation{good}))
	require.ErrorIs(t, verifyD01ColdCondition(&d01ColdPolicyBinding{selected: true, required: true}, want, nil), ErrD01ColdMember)
	for _, tc := range []struct {
		name         string
		observations []D01ColdMemberObservation
	}{
		{"absent", nil},
		{"stale-version", []D01ColdMemberObservation{func() D01ColdMemberObservation { x := good; x.SetVersion--; return x }()}},
		{"stale-context", []D01ColdMemberObservation{func() D01ColdMemberObservation { x := good; x.ContextHash = []byte("prior header"); return x }()}},
		{"duplicate", []D01ColdMemberObservation{good, good}},
		{"conflicting", []D01ColdMemberObservation{good, func() D01ColdMemberObservation {
			x := good
			x.ControllerID = "SYNTHETIC-TEST conflicting controller"
			return x
		}()}},
		{"shared-control", []D01ColdMemberObservation{func() D01ColdMemberObservation { x := good; x.ControllerID = want.OtherControllers[0]; return x }()}},
		{"shared-custody", []D01ColdMemberObservation{func() D01ColdMemberObservation { x := good; x.CustodianID = want.OtherCustodians[0]; return x }()}},
		{"revoked", []D01ColdMemberObservation{func() D01ColdMemberObservation { x := good; x.Revoked = true; return x }()}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			require.ErrorIs(t, CheckD01ColdMemberObservations(want, tc.observations), ErrD01ColdMember)
		})
	}
}
