package drwa

import (
	"testing"

	"github.com/multiversx/mx-chain-go/dataRetriever"
	"github.com/multiversx/mx-chain-go/state"
	"github.com/stretchr/testify/require"
)

// TEST ONLY SP2-58 / native history supplier for refusal tests downstream
// of the history interface. Its exact selected local root is read through
// the real native trie verifier. Its history replies are not evidence of
// completeness and it cannot retain, release or execute anything.
type dep2InitialShardRecheckSupplier struct {
	*initialShardHistoryFixtureSource
	t                        *testing.T
	header                   *HeaderTimeContext
	expected                 NativeInitialPlaneBinding
	after                    func()
	canon, history, selected int
}

var _ NativeInitialPlaneHistorySource = (*dep2InitialShardRecheckSupplier)(nil)
var _ NativeInitialOwnShardApplicabilitySource = (*dep2InitialShardRecheckSupplier)(nil)

func (s *dep2InitialShardRecheckSupplier) RetainNativeRecord(dataRetriever.UnitType, uint32, uint32, []byte, []byte, ...[]byte) error {
	return ErrFinalityImport
}
func (s *dep2InitialShardRecheckSupplier) ReleaseNativeRecord(dataRetriever.UnitType, []byte, []byte) error {
	return ErrFinalityImport
}
func (s *dep2InitialShardRecheckSupplier) VerifyNativeInitialCanonicalHistory(b NativeInitialPlaneBinding) error {
	s.canon++
	require.True(s.t, s.expected.equal(b))
	return nil // TEST ONLY reply; no actual history or admission
}
func (s *dep2InitialShardRecheckSupplier) VerifyNativeInitialPlaneHistory(b NativeInitialPlaneBinding) error {
	s.history++
	require.True(s.t, s.expected.equal(b))
	return nil // TEST ONLY reply; no actual history or admission
}
func (s *dep2InitialShardRecheckSupplier) VerifyNativeInitialSelectedState(NativeInitialPlaneBinding, func([]byte, bool) error) error {
	s.t.Fatal("shard cannot substitute the metachain selected-state reader")
	return ErrFinalityImport
}
func (s *dep2InitialShardRecheckSupplier) VerifyNativeInitialOwnShardApplicability(h *HeaderTimeContext, b NativeInitialPlaneBinding, verify func([]byte, bool) error) error {
	s.selected++
	require.Same(s.t, s.header, h)
	require.True(s.t, s.expected.equal(b))
	if err := verify(s.expected.Root, false); err != nil {
		return err
	}
	if s.after != nil {
		s.after()
	}
	return nil
}

// Every specimen below refuses. Even synthetic history responses cannot
// replace the native store latch or the exact independently re-observed
// local and metachain genesis identities. No positive route is enabled.
func TestDep2Round31InitialShardHistoryRechecksAfterSelectedRead(t *testing.T) {
	x := newInitialShardHistoryFixture(t, true)
	f := x.f
	header := x.ctx
	candidate, err := f.nativeInitialCandidate(header)
	require.NoError(t, err)
	require.Empty(t, candidate.InitialCommitment)
	original := f.args.Source
	s := &dep2InitialShardRecheckSupplier{initialShardHistoryFixtureSource: x.source,
		t: t, header: header, expected: x.binding.clone()}
	f.args.Source = s
	defer func() { f.args.Source = original }()
	root, journal := qualSP224State(t, x.local)

	require.ErrorIs(t, x.local.VerifyDRWANetworkPlaneHeadProtection(), state.ErrDRWANetworkPlaneHead)
	require.ErrorIs(t, f.verifyNativeInitialPlane(header, candidate), ErrFinalityImport)
	require.Equal(t, 1, s.canon)
	require.Equal(t, 1, s.history)
	require.Equal(t, 1, s.selected)
	require.NoError(t, x.local.EnforceDRWANetworkPlaneHead())

	t.Run("live shard domain owner lost after the selected root", func(t *testing.T) {
		original := f.args.HolderPriorDomain
		defer func() { f.args.HolderPriorDomain = original; s.after = nil }()
		s.after = func() { f.args.HolderPriorDomain = nil }
		require.ErrorIs(t, f.verifyNativeInitialPlane(header, candidate), ErrFinalityImport)
		require.Equal(t, 2, s.selected)
	})
	t.Run("network genesis unavailable after the selected root", func(t *testing.T) {
		original := f.args.MetaControlInitial
		defer func() { f.args.MetaControlInitial = original; s.after = nil }()
		s.after = func() { f.args.MetaControlInitial = nil }
		require.ErrorIs(t, f.verifyNativeInitialPlane(header, candidate), ErrFinalityImport)
		require.Equal(t, 3, s.selected)
	})
	t.Run("local chain owner withdrawn after the selected root", func(t *testing.T) {
		original := f.args.HolderPriorChain
		defer func() { f.args.HolderPriorChain = original; s.after = nil }()
		s.after = func() { f.args.HolderPriorChain = nil }
		require.ErrorIs(t, f.verifyNativeInitialPlane(header, candidate), ErrFinalityImport)
		require.Equal(t, 4, s.selected)
	})
	require.Equal(t, 4, s.canon)
	require.Equal(t, 4, s.history)
	// Restore the original real data-only source: complete history stays
	// refused despite the genuine protection latch.
	f.args.Source = original
	require.ErrorIs(t, f.verifyNativeInitialPlane(header, candidate), ErrFinalityImport)
	after, afterJournal := qualSP224State(t, x.local)
	require.Equal(t, root, after)
	require.Equal(t, journal, afterJournal)
}
