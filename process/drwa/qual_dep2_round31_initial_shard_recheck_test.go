package drwa

import (
	"bytes"
	"errors"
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
	t                                 *testing.T
	header                            *HeaderTimeContext
	expected                          NativeInitialPlaneBinding
	after                             func()
	canon, history, selected, release int
}

type c2jSelectedPredecessorRecheckSupplier struct {
	*dep2InitialShardRecheckSupplier
	predecessor []byte
	readErr     error
	calls       int
}

func (s *c2jSelectedPredecessorRecheckSupplier) NativeSelectedMetaPredecessor(binding NativeInitialPlaneBinding) ([]byte, error) {
	s.calls++
	require.True(s.t, s.expected.equal(binding), "the C1 read must use the selected execution binding")
	if s.readErr != nil {
		return nil, s.readErr
	}
	return bytes.Clone(s.predecessor), nil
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
func (s *dep2InitialShardRecheckSupplier) VerifyNativeInitialExecutedRelease(b NativeInitialPlaneBinding) error {
	s.release++
	require.True(s.t, s.expected.equal(b))
	return nil // TEST ONLY reply; the real factory source authenticates continuity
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
	joined := &c2jSelectedPredecessorRecheckSupplier{dep2InitialShardRecheckSupplier: s,
		predecessor: bytes.Clone(x.previous)}
	f.args.Source = joined
	defer func() { f.args.Source = original }()
	root, journal := qualSP224State(t, x.local)

	require.ErrorIs(t, x.local.VerifyDRWANetworkPlaneHeadProtection(), state.ErrDRWANetworkPlaneHead)
	require.ErrorIs(t, f.verifyNativeInitialPlane(header, candidate), ErrFinalityImport)
	require.Zero(t, s.canon)
	require.Zero(t, s.history)
	require.Equal(t, 1, s.selected)
	require.Equal(t, 2, s.release)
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
		original := f.holderPrior
		defer func() { f.holderPrior = original; s.after = nil }()
		s.after = func() { f.holderPrior = nil }
		require.ErrorIs(t, f.verifyNativeInitialPlane(header, candidate), ErrFinalityImport)
		require.Equal(t, 4, s.selected)
	})
	require.Zero(t, s.canon)
	require.Zero(t, s.history)
	require.Equal(t, 8, s.release)
	require.Equal(t, 4, joined.calls)
	// Restore the original real data-only source: complete history stays
	// refused despite the genuine protection latch.
	f.args.Source = original
	require.ErrorIs(t, f.verifyNativeInitialPlane(header, candidate), ErrFinalityImport)
	after, afterJournal := qualSP224State(t, x.local)
	require.Equal(t, root, after)
	require.Equal(t, journal, afterJournal)
}

func TestC2JInitialShardSelectedPredecessorJoinRefusesUnqualifiedHistory(t *testing.T) {
	x := newInitialShardHistoryFixture(t, true)
	candidate, err := x.f.nativeInitialCandidate(x.ctx)
	require.NoError(t, err)
	base := &dep2InitialShardRecheckSupplier{initialShardHistoryFixtureSource: x.source,
		t: t, header: x.ctx, expected: x.binding.clone()}
	joined := &c2jSelectedPredecessorRecheckSupplier{dep2InitialShardRecheckSupplier: base,
		predecessor: bytes.Clone(x.previous)}
	original := x.f.args.Source
	x.f.args.Source = joined
	defer func() { x.f.args.Source = original }()
	root, journal := qualSP224State(t, x.local)
	require.ErrorIs(t, x.f.verifyNativeInitialPlane(x.ctx, candidate), ErrFinalityImport,
		"the selected P and synthetic history replies cannot bypass the exclusive native head")
	require.Equal(t, 1, joined.calls)
	require.Zero(t, base.history, "the shard join uses release continuity after C1 data succeeds")
	require.Equal(t, 2, base.release)

	unavailable := errors.New("selected predecessor unavailable")
	joined.readErr = unavailable
	require.ErrorIs(t, x.f.verifyNativeInitialPlane(x.ctx, candidate), unavailable)
	require.Zero(t, base.history, "no complete-history read follows C1 refusal")
	joined.readErr = nil
	joined.predecessor = x.f.args.Hasher.Compute("foreign selected predecessor")
	require.ErrorIs(t, x.f.verifyNativeInitialPlane(x.ctx, candidate), ErrFinalityImport)
	require.Zero(t, base.history, "a foreign P cannot reach the complete-history gate")
	require.Equal(t, 3, base.release, "foreign P is refused by detached data before the second continuity check")
	after, afterJournal := qualSP224State(t, x.local)
	require.Equal(t, root, after)
	require.Equal(t, journal, afterJournal)
}
