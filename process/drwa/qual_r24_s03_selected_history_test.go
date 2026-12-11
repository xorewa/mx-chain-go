package drwa

import (
	"bytes"
	"testing"

	"github.com/multiversx/mx-chain-go/dataRetriever"

	"github.com/stretchr/testify/require"
)

// Fault-only wrapper of the existing native input owner. This supplies no
// successful history, appointment, case evidence or canonical transition.
type qualR24S03UnavailableHistory struct {
	FinalityEvidenceSource
	calls   int
	binding HolderAppliedPlaneBinding
}

func (s *qualR24S03UnavailableHistory) ReadNativeD01SelectedHistory(_ *HeaderTimeContext, b HolderAppliedPlaneBinding, origin []byte) ([]byte, error) {
	s.calls++
	s.binding = b.clone()
	if len(origin) != 0 {
		return nil, errD01Enrollment
	}
	return nil, ErrFinalityImport
}

// A retention interface without the selected-history capability is not a
// substitute. None of these test-only methods can persist an invented fact.
type qualR24S03RetentionWithoutHistory struct{ FinalityEvidenceSource }

func (s *qualR24S03RetentionWithoutHistory) RetainNativeRecord(dataRetriever.UnitType, uint32, uint32, []byte, []byte, ...[]byte) error {
	return ErrFinalityImport
}
func (s *qualR24S03RetentionWithoutHistory) ReleaseNativeRecord(dataRetriever.UnitType, []byte, []byte) error {
	return ErrFinalityImport
}

func TestQualR24S03NativeHistoryUnavailableRefusesSYNTHETIC(t *testing.T) {
	s, w, request := qualFresh19D01Native(t, false)
	root, journal := qualSP224State(t, w.store)
	root = bytes.Clone(root)
	unchanged := func() {
		now, entries := qualSP224State(t, w.store)
		require.Equal(t, root, now)
		require.Equal(t, journal, entries)
	}
	// Existing detached contract control; no assertion of actual original
	// currentization follows from this synthetic verifier.
	s.canonical = w.current
	require.NoError(t, s.VerifyCanonicalD01Currentization(w.ctx, request))
	require.Equal(t, 1, w.current.calls)
	unchanged()
	w.current.calls = 0

	original := s.finality.args.Source
	unavailable := &qualR24S03UnavailableHistory{FinalityEvidenceSource: original}
	s.finality.args.Source = unavailable
	require.NoError(t, s.checkRetainedCurrentization(w.ctx, request))
	require.ErrorIs(t, s.VerifyCanonicalD01Currentization(w.ctx, request), errD01Enrollment)
	require.Equal(t, 1, unavailable.calls)
	require.Equal(t, request.Binding, unavailable.binding)
	require.Zero(t, w.current.calls, "independent transition callback cannot substitute missing native history")
	unchanged()

	s.finality.args.Source = &qualR24S03RetentionWithoutHistory{FinalityEvidenceSource: original}
	require.ErrorIs(t, s.VerifyCanonicalD01Currentization(w.ctx, request), errD01Enrollment)
	require.Zero(t, w.current.calls)
	unchanged()

	s.finality.args.Source = original
	require.NoError(t, s.VerifyCanonicalD01Currentization(w.ctx, request))
	require.Equal(t, 1, w.current.calls)
	unchanged()
}
