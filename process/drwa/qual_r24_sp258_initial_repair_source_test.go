package drwa

import (
	"bytes"
	"testing"

	"github.com/multiversx/mx-chain-go/config"
	"github.com/multiversx/mx-chain-go/state"
	"github.com/multiversx/mx-chain-go/vm"
	"github.com/stretchr/testify/require"
)

// Entry 253: the history supplier is the existing labelled synthetic C1
// fixture. The profile callback delegates to the exact native importer;
// it cannot produce an admitted repair, authority, or release.
type r24InitialRepairHistory struct {
	*initialProfileTestHistory
	profile func(*HeaderTimeContext) ([32]byte, error)
}

func (h *r24InitialRepairHistory) ReadVerifiedActiveProfileDigestAt(header *HeaderTimeContext) ([32]byte, error) {
	return h.profile(header)
}

func qualR24InitialRepairState(t *testing.T, db state.AccountsAdapter) func() {
	t.Helper()
	before, err := db.RootHash()
	require.NoError(t, err)
	before = bytes.Clone(before)
	journal := db.JournalLen()
	return func() {
		t.Helper()
		after, e := db.RootHash()
		require.NoError(t, e)
		require.Equal(t, before, after)
		require.Equal(t, journal, db.JournalLen())
	}
}

func TestQualR24SP258InitialRepairSource(t *testing.T) {
	x := newQualR31C1MetaProfile(t)
	source := &r24InitialRepairHistory{initialProfileTestHistory: x.source}
	x.owner.args.Source = source
	source.profile = x.owner.NativeInitialActiveProfileReader(source)
	require.NotNil(t, source.profile)
	originalProfile := source.profile
	ready := networkPlaneObservation{release: bytes.Clone(x.initial.releaseDigest[:])}
	expected := planeRepairObservation{nativeProfileResolved: true}
	// Existing C1 and the INITIAL repair-source diagnostic are independent
	// consumers of the same native read. Neither creates repair readiness.
	control := func(t *testing.T) {
		t.Helper()
		unchanged := qualR24InitialRepairState(t, x.db)
		digest, err := originalProfile(x.ctx)
		require.NoError(t, err)
		require.Equal(t, x.initial.profileDigest, digest)
		unchanged()
		unchanged = qualR24InitialRepairState(t, x.db)
		got, err := x.owner.observeNativeInitialPlaneRepair(x.ctx, ready, 1, 1)
		require.NoError(t, err)
		require.Equal(t, expected, got)
		unchanged()
		unchanged = qualR24InitialRepairState(t, x.db)
		evidence, err := (&nativeInitialPlaneRepairEvidenceSource{owner: x.owner, header: x.ctx}).readVerifiedPlaneRepairEvidence(nil, ready.release, nil)
		require.NoError(t, err)
		require.Equal(t, planeRepairEvidence{nativeProfileResolved: true}, evidence)
		unchanged()
	}
	refuse := func(t *testing.T, header *HeaderTimeContext, input networkPlaneObservation, visits uint64, shards uint32, sentinel error) {
		t.Helper()
		unchanged := qualR24InitialRepairState(t, x.db)
		got, err := x.owner.observeNativeInitialPlaneRepair(header, input, visits, shards)
		require.ErrorIs(t, err, sentinel)
		require.Equal(t, sentinel, err)
		require.Equal(t, planeRepairObservation{}, got)
		unchanged()
	}
	control(t)
	for _, tc := range []struct {
		name   string
		change func(*networkPlaneObservation)
	}{
		{"release-unavailable", func(r *networkPlaneObservation) { r.release = nil }},
		{"release-different", func(r *networkPlaneObservation) { r.release = bytes.Clone(r.release); r.release[0] ^= 1 }},
		{"action-present", func(r *networkPlaneObservation) { r.action = []byte("synthetic-transition") }},
		{"parent-present", func(r *networkPlaneObservation) { r.releaseParent = []byte("synthetic-parent") }},
		{"family-present", func(r *networkPlaneObservation) { r.family = networkReleaseFamily }},
		{"mode-present", func(r *networkPlaneObservation) { r.mode = "FAIL_SAFE" }},
		{"submitted", func(r *networkPlaneObservation) { r.submitted = true }},
		{"canonical", func(r *networkPlaneObservation) { r.canonical = true }},
		{"all-ack", func(r *networkPlaneObservation) { r.allACK = true }},
		{"prior-present", func(r *networkPlaneObservation) { r.prior = []byte{1} }},
		{"dependencies-present", func(r *networkPlaneObservation) { r.dependencies = []byte{1} }},
		{"head-present", func(r *networkPlaneObservation) { r.headCommitment = []byte{1} }},
		{"applied-present", func(r *networkPlaneObservation) { r.applied = []bool{false} }},
		{"acknowledged-present", func(r *networkPlaneObservation) { r.acknowledged = []bool{false} }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			input := ready
			tc.change(&input)
			refuse(t, x.ctx, input, 1, 1, errRepairConstructionObservation)
			control(t)
		})
	}
	refuse(t, x.ctx, ready, 0, 1, errRepairConstructionObservation)
	refuse(t, x.ctx, ready, 1, 0, errRepairConstructionObservation)
	refuse(t, nil, ready, 1, 1, errRepairConstructionObservation)
	control(t)

	t.Run("canonical-history-refusal", func(t *testing.T) {
		source.err = ErrFinalityImport
		defer func() { source.err = nil }()
		refuse(t, x.ctx, ready, 1, 1, ErrFinalityImport)
	})
	control(t)
	t.Run("history-refusal", func(t *testing.T) {
		source.historyErr = ErrFinalityImport
		defer func() { source.historyErr = nil }()
		refuse(t, x.ctx, ready, 1, 1, ErrFinalityImport)
	})
	control(t)
	t.Run("profile-source-unavailable", func(t *testing.T) {
		x.owner.args.Source = x.source
		defer func() { x.owner.args.Source = source }()
		refuse(t, x.ctx, ready, 1, 1, ErrFinalityImport)
	})
	control(t)
	t.Run("profile-binding-invalidated", func(t *testing.T) {
		source.profile = func(*HeaderTimeContext) ([32]byte, error) { return [32]byte{}, ErrFinalityImport }
		defer func() { source.profile = originalProfile }()
		refuse(t, x.ctx, ready, 1, 1, ErrFinalityImport)
	})
	control(t)
	t.Run("different-profile", func(t *testing.T) {
		source.profile = func(h *HeaderTimeContext) ([32]byte, error) {
			d, e := originalProfile(h)
			d[0] ^= 1
			return d, e
		}
		defer func() { source.profile = originalProfile }()
		refuse(t, x.ctx, ready, 1, 1, ErrFinalityImport)
	})
	control(t)
	t.Run("release-class-installed", func(t *testing.T) {
		x.input.Minimum.ActionClasses = []config.DRWAActionClass{{Name: networkReleaseClass, SubjectKind: 4}}
		defer func() { x.input.Minimum.ActionClasses = nil }()
		refuse(t, x.ctx, ready, 1, 1, ErrFinalityImport)
	})
	control(t)
	t.Run("convergence-family-installed", func(t *testing.T) {
		convergenceFamilies[networkReleaseFamily] = &convergenceFamily{}
		defer delete(convergenceFamilies, networkReleaseFamily)
		refuse(t, x.ctx, ready, 1, 1, ErrFinalityImport)
	})
	control(t)
	for _, s := range []*nativeInitialPlaneRepairEvidenceSource{nil, {header: x.ctx}} {
		unchanged := qualR24InitialRepairState(t, x.db)
		e, err := s.readVerifiedPlaneRepairEvidence(nil, ready.release, nil)
		require.ErrorIs(t, err, errRepairConstructionObservation)
		require.Zero(t, e)
		unchanged()
	}
	unchanged := qualR24InitialRepairState(t, x.db)
	o, err := observePlaneRepair(ready, nil, 1, 1)
	require.ErrorIs(t, err, errRepairConstructionObservation)
	require.Zero(t, o)
	unchanged()
	control(t)
}

func TestQualR24SP258InitialRepairShardHistoryUnavailable(t *testing.T) {
	x := newInitialShardHistoryFixture(t, true)
	// Reuse the existing ordinary-data history control; it has real
	// retained native roots and ordinary record changes. It does not
	// establish the required canonical cross-notarized history.
	unchanged := qualR24InitialRepairState(t, x.local)
	require.NoError(t, x.f.verifyNativeInitialShardHistoryData(x.ctx, x.binding, x.previous))
	unchanged()
	source := &initialShardProfileHoldSource{
		initialShardHistoryFixtureSource: x.source,
		localBinding:                     x.binding.clone(),
		previous:                         bytes.Clone(x.previous),
	}
	x.f.args.Source = source
	var requested [][]byte
	source.afterReadHash = func(hash []byte) { requested = append(requested, bytes.Clone(hash)) }
	retained := bytes.Clone(source.retainedMetaFixture.raw[string(x.tip)])
	require.NotEmpty(t, retained)
	delete(source.retainedMetaFixture.raw, string(x.tip))
	ready := networkPlaneObservation{release: bytes.Clone(x.f.args.MetaControlInitial.Minimum.ReleaseDigest[:])}
	// The removed record is this node's own retention (pruned or lost):
	// node-local, never a public hold (coordinator ruling on N-2, by cause).
	unchanged = qualR24InitialRepairState(t, x.local)
	got, err := x.f.observeNativeInitialPlaneRepair(x.ctx, ready, 1, 1)
	require.ErrorIs(t, err, vm.ErrDRWAExecution)
	require.ErrorIs(t, err, ErrFinalityImport)
	require.Zero(t, got)
	require.NotEmpty(t, requested)
	require.Equal(t, x.tip, requested[len(requested)-1], "repair withholds readiness at the unavailable native dependency")
	require.Zero(t, source.historyCalls)
	unchanged()
	source.retainedMetaFixture.raw[string(x.tip)] = retained
	// Deterministic cause, designed hold: an authenticated committed
	// predecessor that is not the cross-notarized one is decided by
	// committed data alone and keeps the exact refusal.
	source.previous = bytes.Clone(x.legacy)
	unchanged = qualR24InitialRepairState(t, x.local)
	got, err = x.f.observeNativeInitialPlaneRepair(x.ctx, ready, 1, 1)
	require.ErrorIs(t, err, ErrFinalityImport)
	require.Equal(t, ErrFinalityImport, err)
	require.Zero(t, got)
	require.Zero(t, source.historyCalls)
	unchanged()
}
