package drwa

import (
	"bytes"
	"errors"
)

// These are decoded observations, not an enrollment wire format or a roster
// source. Only a separately authenticated current native reader may supply
// them. The D01 class/purpose decision has not installed such a reader.
var ErrD01ColdMember = errors.New("D01 cold-member observation refused")
var ErrD01ColdPolicyUnbound = errors.New("D01 mandatory cold-member policy unbound")

type D01ColdMemberExpectation struct {
	SetID, MemberID                   string
	SetVersion                        uint64
	ContextHash                       []byte
	OtherControllers, OtherCustodians []string
}

type D01ColdMemberObservation struct {
	SetID, MemberID, ControllerID, CustodianID string
	SetVersion                                 uint64
	ContextHash                                []byte
	Revoked                                    bool
}

// CheckD01ColdMemberObservations is a structural rejection oracle for the
// exact authenticated current view. It does not prove source authenticity,
// human independence, or that a given operation requires a cold member.
func CheckD01ColdMemberObservations(want D01ColdMemberExpectation, observations []D01ColdMemberObservation) error {
	if want.SetID == "" || want.MemberID == "" || len(want.ContextHash) == 0 || len(observations) != 1 {
		return ErrD01ColdMember
	}
	got := observations[0]
	if got.SetID != want.SetID || got.MemberID != want.MemberID || got.SetVersion != want.SetVersion ||
		!bytes.Equal(got.ContextHash, want.ContextHash) || got.ControllerID == "" || got.CustodianID == "" || got.Revoked {
		return ErrD01ColdMember
	}
	for _, controller := range want.OtherControllers {
		if controller == "" || controller == got.ControllerID {
			return ErrD01ColdMember
		}
	}
	for _, custodian := range want.OtherCustodians {
		if custodian == "" || custodian == got.CustodianID {
			return ErrD01ColdMember
		}
	}
	return nil
}

// No production constructor installs a selected D01 cold condition. This
// boundary remains closed until the owner selects the class/purpose rule and
// an authenticated native current reader is independently appointed.
type d01ColdPolicyBinding struct {
	selected bool
	required bool
}

func verifyD01ColdCondition(binding *d01ColdPolicyBinding, want D01ColdMemberExpectation, observations []D01ColdMemberObservation) error {
	if binding == nil || !binding.selected {
		return ErrD01ColdPolicyUnbound
	}
	if !binding.required {
		return nil
	}
	return CheckD01ColdMemberObservations(want, observations)
}
