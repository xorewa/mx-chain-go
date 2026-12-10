package drwa

import (
	"bytes"
	"errors"
	"testing"

	"github.com/multiversx/mx-chain-core-go/core"
	"github.com/stretchr/testify/require"
)

// Snapshot each invocation separately, including accepted controls. The root
// must be detached from the store before invoking the reader.
func r57RootSourceStateUnchanged(t *testing.T, store qualSP224Store) func() {
	t.Helper()
	root, journal := qualSP224State(t, store)
	root = bytes.Clone(root)
	return func() {
		t.Helper()
		after, afterJournal := qualSP224State(t, store)
		require.Equal(t, root, after)
		require.Equal(t, journal, afterJournal)
	}
}

// The physical records and source are the existing labelled fixture. These
// tests qualify only the receiver's consistency checks, not a root supplier.
func TestQualR57NativeRootSourcePhaseConcordance(t *testing.T) {
	const lineage = RootDrwaAuthAdmin
	for _, tc := range []struct {
		name   string
		phase  RootFencePhase
		shard  uint32
		active bool
		change func(*RootTransitionProgress)
	}{
		{"fence credit", RootFenceDisseminating, 1, false, func(p *RootTransitionProgress) { p.FenceACK = []uint32{1, 2} }},
		{"clear credit", RootFenceClearConvergence, 0, true, func(p *RootTransitionProgress) { p.ClearACK = []uint32{0} }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			r, source, _, done := r57NativeRootFixture(t, tc.phase, tc.active, lineage, tc.shard)
			defer done()
			store := r.prior.codec.state.accounts.(*qualNativeStore)
			before, journal := qualSP224State(t, store)
			read := func() (RootLocalEffectivityRead, error) {
				unchanged := r57RootSourceStateUnchanged(t, store)
				got, err := r.ReadVerifiedLocalRootEffectivity(tc.shard, lineage)
				unchanged()
				return got, err
			}
			control, err := read()
			require.NoError(t, err)
			require.Equal(t, tc.active, control.LocalActive)
			require.Equal(t, tc.phase, control.Read.Transition.Phase)

			original := source.selected[lineage]
			changed := original
			p := *original.progress
			tc.change(&p)
			require.NoError(t, p.Validate(), "the logical phase itself is internally consistent")
			changed.progress = &p
			source.selected[lineage] = changed
			got, err := read()
			require.ErrorIs(t, err, ErrRootEffectivity)
			require.Equal(t, RootLocalEffectivityRead{}, got)
			after, afterJournal := qualSP224State(t, store)
			require.Equal(t, before, after)
			require.Equal(t, journal, afterJournal)
			source.selected[lineage] = original
			got, err = read()
			require.NoError(t, err)
			require.Equal(t, control, got)
		})
	}
}

// The remaining comparisons are checked at the typed phase boundary before
// any physical lookup. Each changes just one datum of the accepted selection.
func TestQualR57NativeRootSourceTypedPhaseChecks(t *testing.T) {
	const lineage = RootDrwaAuthAdmin
	for _, tc := range []struct {
		name   string
		phase  RootFencePhase
		active bool
		shard  uint32
		change func(*nativeRootSelection, *uint32)
	}{
		{"current body predecessor absent", RootFenceTerminal, false, 0, func(s *nativeRootSelection, _ *uint32) { s.version.predecessor = nil }},
		{"current body predecessor differs", RootFenceTerminal, false, 0, func(s *nativeRootSelection, _ *uint32) {
			other := *s.version.predecessor
			other.version.Hash = r04TestDigest("different fixture predecessor")
			s.version.predecessor = &other
		}},
		{"metachain fence differs", RootFenceCurrentConvergence, true, core.MetachainShardId, func(s *nativeRootSelection, _ *uint32) { s.localActive = false }},
		{"outside credited shard universe", RootFenceTerminal, false, 0, func(s *nativeRootSelection, shard *uint32) { *shard = s.progress.Shards }},
		{"readiness active", RootFenceTargetReadiness, true, 0, func(s *nativeRootSelection, _ *uint32) { s.localActive = false }},
		{"current convergence active", RootFenceCurrentConvergence, true, 0, func(s *nativeRootSelection, _ *uint32) { s.localActive = false }},
		{"terminal clear", RootFenceTerminal, false, 0, func(s *nativeRootSelection, _ *uint32) { s.localActive = true }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			r, source, _, done := r57NativeRootFixture(t, tc.phase, tc.active, lineage, 0)
			defer done()
			store := r.prior.codec.state.accounts.(*qualNativeStore)
			before, journal := qualSP224State(t, store)
			original := source.selected[lineage]
			shard, changed := tc.shard, original
			verify := func(shard uint32, selection nativeRootSelection) error {
				unchanged := r57RootSourceStateUnchanged(t, store)
				err := verifyNativeRootLocalProgress(shard, selection)
				unchanged()
				return err
			}
			require.NoError(t, verify(shard, original))
			tc.change(&changed, &shard)
			require.ErrorIs(t, verify(shard, changed), ErrRootEffectivity)
			after, afterJournal := qualSP224State(t, store)
			require.Equal(t, before, after)
			require.Equal(t, journal, afterJournal)
			require.NoError(t, verify(tc.shard, original))
		})
	}
}

func TestQualR57NativeRootSourceUnavailableIdentity(t *testing.T) {
	const lineage = RootDrwaAuthAdmin
	r, source, _, done := r57NativeRootFixture(t, 0, false, lineage, 0)
	defer done()
	store := r.prior.codec.state.accounts.(*qualNativeStore)
	before, journal := qualSP224State(t, store)
	read := func() (RootLocalEffectivityRead, error) {
		unchanged := r57RootSourceStateUnchanged(t, store)
		got, err := r.ReadVerifiedLocalRootEffectivity(0, lineage)
		unchanged()
		return got, err
	}
	control, err := read()
	require.NoError(t, err)
	source.err = errors.New("labelled source unavailable")
	got, err := read()
	require.ErrorIs(t, err, ErrRootEffectivity)
	require.ErrorIs(t, err, source.err)
	require.Equal(t, RootLocalEffectivityRead{}, got)
	after, afterJournal := qualSP224State(t, store)
	require.Equal(t, before, after)
	require.Equal(t, journal, afterJournal)
	source.err = nil
	got, err = read()
	require.NoError(t, err)
	require.Equal(t, control, got)
}
