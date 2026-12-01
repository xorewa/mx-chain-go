package drwa

import (
	"errors"
	"testing"

	"github.com/stretchr/testify/require"
)

func qualF3RootVersion(version uint64, hash string) RootAuthorityVersion {
	return RootAuthorityVersion{Version: version, Hash: []byte(hash)}
}

func qualF3RootProgress(lineage RootLineage, phase RootFencePhase) RootTransitionProgress {
	old, target := qualF3RootVersion(1, "old"), qualF3RootVersion(2, "target")
	p := RootTransitionProgress{
		TransitionID: []byte("fixture-transition"), Lineage: lineage,
		Old: old, Target: target, Current: old, Phase: phase, Active: true, Shards: 3,
	}
	all := func() []uint32 { return []uint32{0, 1, 2} }
	switch phase {
	case RootFenceDisseminating:
		p.FenceACK = []uint32{0, 2}
	case RootFenceTargetReadiness:
		p.FenceACK, p.TargetReadyACK = all(), []uint32{1, 2}
	case RootFenceCurrentConvergence:
		p.Current = target
		p.FenceACK, p.TargetReadyACK, p.CurrentACK = all(), all(), []uint32{0}
	case RootFenceClearConvergence:
		p.Current, p.Active = target, false
		p.FenceACK, p.TargetReadyACK, p.CurrentACK, p.ClearACK = all(), all(), all(), []uint32{1}
	case RootFenceTerminal:
		p.Current, p.Active = target, false
		p.FenceACK, p.TargetReadyACK, p.CurrentACK, p.ClearACK = all(), all(), all(), all()
	}
	return p
}

// These are already verified observation fixtures, not certificates, release
// approvals, native state or ACKs. Every barrier requires all three shards.
func TestQualF3RootEffectivityThreeShardBarriers(t *testing.T) {
	phases := []RootFencePhase{RootFenceDisseminating, RootFenceTargetReadiness,
		RootFenceCurrentConvergence, RootFenceClearConvergence, RootFenceTerminal}
	for _, lineage := range []RootLineage{RootDrwaAuthAdmin, RootRecoveryAuthority, RootNetworkGovernance} {
		for _, phase := range phases {
			p := qualF3RootProgress(lineage, phase)
			require.NoError(t, p.Validate())
			require.Equal(t, qualF3RootProgress(lineage, phase), p, "read-only")
		}
	}
	tests := []struct {
		name   string
		phase  RootFencePhase
		change func(*RootTransitionProgress)
	}{
		{"no transition", RootFenceDisseminating, func(p *RootTransitionProgress) { p.TransitionID = nil }},
		{"unknown lineage", RootFenceDisseminating, func(p *RootTransitionProgress) { p.Lineage = 0 }},
		{"no shards", RootFenceDisseminating, func(p *RootTransitionProgress) { p.Shards = 0 }},
		{"too many shards", RootFenceDisseminating, func(p *RootTransitionProgress) { p.Shards = maxCarrierLegs + 1 }},
		{"no old hash", RootFenceDisseminating, func(p *RootTransitionProgress) { p.Old.Hash = nil }},
		{"no target hash", RootFenceDisseminating, func(p *RootTransitionProgress) { p.Target.Hash = nil }},
		{"no current hash", RootFenceDisseminating, func(p *RootTransitionProgress) { p.Current.Hash = nil }},
		{"same version", RootFenceDisseminating, func(p *RootTransitionProgress) { p.Target.Version = p.Old.Version }},
		{"same hash", RootFenceDisseminating, func(p *RootTransitionProgress) { p.Target.Hash = p.Old.Hash }},
		{"unknown phase", RootFenceDisseminating, func(p *RootTransitionProgress) { p.Phase = 0 }},
		{"too many credits", RootFenceDisseminating, func(p *RootTransitionProgress) { p.FenceACK = []uint32{0, 1, 2, 3} }},
		{"duplicate credit", RootFenceTargetReadiness, func(p *RootTransitionProgress) { p.FenceACK = []uint32{0, 0, 2} }},
		{"unknown shard", RootFenceTargetReadiness, func(p *RootTransitionProgress) { p.TargetReadyACK = []uint32{3} }},
		{"bad current credit", RootFenceCurrentConvergence, func(p *RootTransitionProgress) { p.CurrentACK = []uint32{3} }},
		{"bad clear credit", RootFenceClearConvergence, func(p *RootTransitionProgress) { p.ClearACK = []uint32{3} }},
		{"pointer unchanged with wrong version", RootFenceDisseminating, func(p *RootTransitionProgress) { p.Current.Version++ }},
		{"pointer unchanged with wrong hash", RootFenceDisseminating, func(p *RootTransitionProgress) { p.Current.Hash = []byte("other") }},
		{"fence cleared before dissemination", RootFenceDisseminating, func(p *RootTransitionProgress) { p.Active = false }},
		{"target credit before fence", RootFenceDisseminating, func(p *RootTransitionProgress) { p.TargetReadyACK = []uint32{0} }},
		{"target phase without fence ACK", RootFenceTargetReadiness, func(p *RootTransitionProgress) { p.FenceACK = []uint32{0, 1} }},
		{"current before target all", RootFenceCurrentConvergence, func(p *RootTransitionProgress) { p.TargetReadyACK = []uint32{0, 1} }},
		{"clear before current all", RootFenceClearConvergence, func(p *RootTransitionProgress) { p.CurrentACK = []uint32{0, 1} }},
		{"terminal before clear all", RootFenceTerminal, func(p *RootTransitionProgress) { p.ClearACK = []uint32{0, 1} }},
		{"terminal while active", RootFenceTerminal, func(p *RootTransitionProgress) { p.Active = true }},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			p := qualF3RootProgress(RootDrwaAuthAdmin, tc.phase)
			tc.change(&p)
			require.ErrorIs(t, p.Validate(), ErrRootEffectivity)
			expected := qualF3RootProgress(RootDrwaAuthAdmin, tc.phase)
			tc.change(&expected)
			require.Equal(t, expected, p, "refused observation is unmodified")
		})
	}
}

type qualF3RootReader struct {
	snapshot RootEffectivitySnapshot
	err      error
	reads    int
	token    []byte
	epoch    uint64
	ceb      []byte
}

func (r *qualF3RootReader) IsInterfaceNil() bool { return r == nil }
func (r *qualF3RootReader) ReadVerifiedRootEffectivity(token []byte, epoch uint64, cebHash []byte) (RootEffectivitySnapshot, error) {
	r.reads++
	r.token, r.epoch, r.ceb = token, epoch, cebHash
	return r.snapshot, r.err
}

func qualF3RootSnapshot() RootEffectivitySnapshot {
	terminal := qualF3RootProgress(RootRecoveryAuthority, RootFenceTerminal)
	return RootEffectivitySnapshot{
		Token: []byte("token"), Epoch: 7, CEBHash: []byte("current-ceb"),
		Required: []RootLineage{RootDrwaAuthAdmin, RootRecoveryAuthority, RootNetworkGovernance},
		Reads: []RootEffectivityRead{
			{Lineage: RootDrwaAuthAdmin, Current: qualF3RootVersion(1, "admin"), Kind: RootFenceProvenAbsent},
			{Lineage: RootRecoveryAuthority, Current: terminal.Current, Kind: RootFenceTransition, Transition: &terminal},
			{Lineage: RootNetworkGovernance, Current: qualF3RootVersion(1, "ng"), Kind: RootFenceProvenAbsent},
		},
	}
}

func TestQualF3RootOpenRequiresExplicitCurrentProof(t *testing.T) {
	token, ceb := []byte("token"), []byte("current-ceb")
	var absent *qualF3RootReader
	_, err := NewRootOpenFenceCheck(absent)
	require.ErrorIs(t, err, ErrRootEffectivity)
	_, err = NewRootOpenFenceCheck(nil)
	require.ErrorIs(t, err, ErrRootEffectivity)
	var noCheck *RootOpenFenceCheck
	require.ErrorIs(t, noCheck.VerifyNoBlockingRootFence(token, 7, ceb), ErrRootEffectivity)
	require.ErrorIs(t, (&RootOpenFenceCheck{}).VerifyNoBlockingRootFence(token, 7, ceb), ErrRootEffectivity)

	reader := &qualF3RootReader{snapshot: qualF3RootSnapshot()}
	check, err := NewRootOpenFenceCheck(reader)
	require.NoError(t, err)
	require.NoError(t, check.VerifyNoBlockingRootFence(token, 7, ceb))
	require.Equal(t, 1, reader.reads, "explicit current read")
	require.Equal(t, token, reader.token)
	require.Equal(t, uint64(7), reader.epoch)
	require.Equal(t, ceb, reader.ceb)
	require.Equal(t, qualF3RootSnapshot(), reader.snapshot, "no change to observation")
	require.ErrorIs(t, check.VerifyNoBlockingRootFence(nil, 7, ceb), ErrRootEffectivity)
	require.ErrorIs(t, check.VerifyNoBlockingRootFence(token, 7, nil), ErrRootEffectivity)
	require.Equal(t, 1, reader.reads, "invalid coordinates denied before read")

	cause := errors.New("current root proof not established")
	reader.err = cause
	err = check.VerifyNoBlockingRootFence(token, 7, ceb)
	require.ErrorIs(t, err, ErrRootEffectivity)
	require.ErrorIs(t, err, cause)
	reader.err = nil

	tests := []struct {
		name   string
		change func(*RootEffectivitySnapshot)
	}{
		{"wrong token", func(s *RootEffectivitySnapshot) { s.Token = []byte("other") }},
		{"wrong epoch", func(s *RootEffectivitySnapshot) { s.Epoch++ }},
		{"wrong CEB", func(s *RootEffectivitySnapshot) { s.CEBHash = []byte("other") }},
		{"unknown applicability", func(s *RootEffectivitySnapshot) { s.Required = nil; s.Reads = nil }},
		{"excess roots", func(s *RootEffectivitySnapshot) {
			s.Required = append(s.Required, 0)
			s.Reads = append(s.Reads, RootEffectivityRead{})
		}},
		{"missing proof", func(s *RootEffectivitySnapshot) { s.Reads = s.Reads[:2] }},
		{"unrecognized lineage", func(s *RootEffectivitySnapshot) { s.Required[0] = 0 }},
		{"duplicate lineage", func(s *RootEffectivitySnapshot) { s.Required[1] = s.Required[0] }},
		{"unexpected read", func(s *RootEffectivitySnapshot) { s.Reads[2].Lineage = 0 }},
		{"duplicate read", func(s *RootEffectivitySnapshot) { s.Reads[2] = s.Reads[0] }},
		{"pointer absent", func(s *RootEffectivitySnapshot) { s.Reads[0].Current.Hash = nil }},
		{"no explicit absence proof", func(s *RootEffectivitySnapshot) { s.Reads[0].Kind = 0 }},
		{"absence with conflicting transition", func(s *RootEffectivitySnapshot) { s.Reads[0].Transition = s.Reads[1].Transition }},
		{"missing transition", func(s *RootEffectivitySnapshot) { s.Reads[1].Transition = nil }},
		{"wrong transition lineage", func(s *RootEffectivitySnapshot) { s.Reads[1].Transition.Lineage = RootNetworkGovernance }},
		{"wrong transition pointer", func(s *RootEffectivitySnapshot) { s.Reads[1].Current.Version++ }},
		{"not terminal", func(s *RootEffectivitySnapshot) {
			p := qualF3RootProgress(RootRecoveryAuthority, RootFenceClearConvergence)
			s.Reads[1].Transition = &p
		}},
		{"active despite terminal", func(s *RootEffectivitySnapshot) { s.Reads[1].Transition.Active = true }},
		{"terminal missing shard", func(s *RootEffectivitySnapshot) { s.Reads[1].Transition.ClearACK = []uint32{0, 1} }},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			reader.snapshot = qualF3RootSnapshot()
			tc.change(&reader.snapshot)
			before := reader.reads
			require.ErrorIs(t, check.VerifyNoBlockingRootFence(token, 7, ceb), ErrRootEffectivity)
			require.Equal(t, before+1, reader.reads)
			expected := qualF3RootSnapshot()
			tc.change(&expected)
			require.Equal(t, expected, reader.snapshot)
		})
	}
	for _, phase := range []RootFencePhase{RootFenceDisseminating, RootFenceTargetReadiness, RootFenceCurrentConvergence, RootFenceClearConvergence} {
		reader.snapshot = qualF3RootSnapshot()
		p := qualF3RootProgress(RootRecoveryAuthority, phase)
		reader.snapshot.Reads[1].Transition, reader.snapshot.Reads[1].Current = &p, p.Current
		require.ErrorIs(t, check.VerifyNoBlockingRootFence(token, 7, ceb), ErrRootEffectivity)
	}
	// An explicitly resolved empty profile set is not an absent observation.
	reader.snapshot = qualF3RootSnapshot()
	reader.snapshot.Required = []RootLineage{}
	reader.snapshot.Reads = nil
	require.NoError(t, check.VerifyNoBlockingRootFence(token, 7, ceb))
}

// The root-specific obligations cannot be substituted by the programme
// authority floor. This checks requirements, not the existence of a ceremony.
func TestQualF3RootSuccessionRequirements(t *testing.T) {
	for _, tc := range []struct {
		lineage         RootLineage
		mode            RootSuccessionMode
		authorities     []RootLineage
		timing          RootTimelockClass
		public, release bool
	}{
		{RootDrwaAuthAdmin, RootNormalRotation, []RootLineage{RootDrwaAuthAdmin, RootNetworkGovernance}, RootRotationTimelock, false, false},
		{RootDrwaAuthAdmin, RootRecoveryRotation, []RootLineage{RootRecoveryAuthority, RootNetworkGovernance}, RootRecoveryTimelock, true, false},
		{RootRecoveryAuthority, RootNormalRotation, []RootLineage{RootRecoveryAuthority, RootNetworkGovernance}, RootColdRotationTimelock, false, false},
		{RootNetworkGovernance, RootConstitutionalSuccession, nil, RootReleaseActivation, false, true},
	} {
		r, err := DescribeRootSuccession(tc.lineage, tc.mode)
		require.NoError(t, err)
		require.Equal(t, tc.authorities, r.CurrentAuthorities)
		require.Equal(t, tc.timing, r.Schedule)
		require.True(t, r.SuccessorControlProof)
		require.Equal(t, tc.public, r.PublicProposalCommitment)
		require.Equal(t, tc.release, r.ConstitutionalReleaseEvidence)
	}
	for _, tc := range []struct {
		lineage RootLineage
		mode    RootSuccessionMode
	}{
		{RootRecoveryAuthority, RootRecoveryRotation},
		{RootNetworkGovernance, RootNormalRotation},
		{RootNetworkGovernance, RootRecoveryRotation},
		{RootDrwaAuthAdmin, RootConstitutionalSuccession},
		{RootRecoveryAuthority, RootConstitutionalSuccession},
		{0, RootNormalRotation},
		{RootDrwaAuthAdmin, 0},
	} {
		result, err := DescribeRootSuccession(tc.lineage, tc.mode)
		require.ErrorIs(t, err, ErrRootEffectivity)
		require.Equal(t, RootSuccessionRequirements{}, result)
	}
}
