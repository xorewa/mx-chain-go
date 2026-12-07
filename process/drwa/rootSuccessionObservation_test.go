package drwa

import (
	"errors"
	"fmt"
	"github.com/stretchr/testify/require"
	"testing"
)

// Documentary fixture only: the reader records independently required reads,
// with no keys, signatures, real rosters, schedule or native proof admission.
type rootCeremonyObservationFixture struct {
	t           *testing.T
	subject     RootSuccessionSubject
	unavailable string
	calls       []string
}

func (f *rootCeremonyObservationFixture) record(subject RootSuccessionSubject, name string) error {
	f.t.Helper()
	require.Equal(f.t, f.subject, subject)
	f.calls = append(f.calls, name)
	if name == f.unavailable {
		return errors.New("fixture observation unavailable")
	}
	return nil
}
func (f *rootCeremonyObservationFixture) ReadCurrentRootApproval(s RootSuccessionSubject, l RootLineage) error {
	return f.record(s, fmt.Sprintf("approval-%d", l))
}
func (f *rootCeremonyObservationFixture) ReadRootSchedule(s RootSuccessionSubject, c RootTimelockClass) error {
	return f.record(s, fmt.Sprintf("schedule-%d", c))
}
func (f *rootCeremonyObservationFixture) ReadSuccessorControlProof(s RootSuccessionSubject) error {
	return f.record(s, "successor")
}
func (f *rootCeremonyObservationFixture) ReadPublicProposalCommitment(s RootSuccessionSubject) error {
	return f.record(s, "public")
}
func (f *rootCeremonyObservationFixture) ReadConstitutionalRelease(s RootSuccessionSubject) error {
	return f.record(s, "release")
}
func (f *rootCeremonyObservationFixture) IsInterfaceNil() bool { return f == nil }

func TestQualSP256ObserveRootSuccessionCeremony(t *testing.T) {
	for _, tc := range []struct {
		lineage RootLineage
		mode    RootSuccessionMode
		calls   []string
	}{
		{RootDrwaAuthAdmin, RootNormalRotation, []string{"approval-1", "approval-3", "schedule-1", "successor"}},
		{RootDrwaAuthAdmin, RootRecoveryRotation, []string{"approval-2", "approval-3", "schedule-3", "successor", "public"}},
		{RootRecoveryAuthority, RootNormalRotation, []string{"approval-2", "approval-3", "schedule-2", "successor"}},
		{RootNetworkGovernance, RootConstitutionalSuccession, []string{"release", "schedule-4", "successor"}},
	} {
		s := RootSuccessionSubject{TransitionID: []byte("documentary-transition"), Lineage: tc.lineage, Mode: tc.mode, Old: RootAuthorityVersion{1, []byte("old")}, Target: RootAuthorityVersion{2, []byte("target")}}
		f := &rootCeremonyObservationFixture{t: t, subject: s}
		require.NoError(t, ObserveRootSuccessionCeremony(f, s))
		require.Equal(t, tc.calls, f.calls)
		for i, name := range tc.calls {
			f.calls = nil
			f.unavailable = name
			require.Error(t, ObserveRootSuccessionCeremony(f, s))
			require.Equal(t, tc.calls[:i+1], f.calls)
		}
	}
}

func TestQualSP256ObserveRootSuccessionUnavailable(t *testing.T) {
	s := RootSuccessionSubject{TransitionID: []byte("documentary-transition"), Lineage: RootRecoveryAuthority, Mode: RootNormalRotation, Old: RootAuthorityVersion{1, []byte("old")}, Target: RootAuthorityVersion{2, []byte("target")}}
	f := &rootCeremonyObservationFixture{t: t, subject: s}
	require.Error(t, ObserveRootSuccessionCeremony(nil, s))
	require.Error(t, ObserveRootSuccessionCeremony(f, RootSuccessionSubject{}))
	s.Mode = 0
	require.Error(t, ObserveRootSuccessionCeremony(f, s))
	require.Empty(t, f.calls)
}

func TestQualSP256ObserveRootSuccessionStart(t *testing.T) {
	for _, tc := range []struct {
		lineage RootLineage
		mode    RootSuccessionMode
	}{
		{RootDrwaAuthAdmin, RootNormalRotation},
		{RootDrwaAuthAdmin, RootRecoveryRotation},
		{RootRecoveryAuthority, RootNormalRotation},
		{RootNetworkGovernance, RootConstitutionalSuccession},
	} {
		p := qualF3RootProgress(tc.lineage, RootFenceDisseminating)
		s := RootSuccessionSubject{TransitionID: p.TransitionID, Lineage: tc.lineage, Mode: tc.mode, Old: p.Old, Target: p.Target}
		f := &rootCeremonyObservationFixture{t: t, subject: s}
		require.NoError(t, ObserveRootSuccessionStart(f, s, p))
		require.NotEmpty(t, f.calls)
		f.calls = nil
		// A report with a later phase cannot represent the start observation.
		require.Error(t, ObserveRootSuccessionStart(f, s, qualF3RootProgress(tc.lineage, RootFenceTargetReadiness)))
		require.Empty(t, f.calls)
		// No material supplied by the reader is treated as a start record.
		require.Error(t, ObserveRootSuccessionStart(f, s, RootTransitionProgress{}))
		require.Empty(t, f.calls)
	}
}
