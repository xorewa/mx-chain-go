package drwa

import (
	"bytes"
	"testing"

	"github.com/multiversx/mx-chain-go/storage"
	"github.com/multiversx/mx-chain-go/vm"
	"github.com/stretchr/testify/require"
)

func TestY10D01CanonicalOriginalKeepsProofReaderStoreFault(t *testing.T) {
	history := &qualR24S03HistoryFixture{}
	s, w, _ := qualFresh19D01NativeWithHistory(t, "synthetic-sp2-03-programme-1", 0, false, false, history)
	source, ok := s.finality.args.Source.(*sp222Source)
	require.True(t, ok)
	s.finality.args.RecipientEvidenceBytes = qualEvidenceLimitsForS03Test()
	native := &qualR24S03SelectedStateFixture{sp222Source: source, states: history.states,
		budget: qualEvidenceLimitsForS03Test() / 2}
	s.finality.args.Source = native
	root, journal := qualSP224State(t, w.store)
	root = bytes.Clone(root)
	control, err := s.finality.readD01CanonicalOriginal(history.states, 2, native.budget)
	require.NoError(t, err)
	require.Equal(t, history.want, control)
	verifier, ok := s.finality.reader.proofs.(*canonicalTestProofVerifier)
	require.True(t, ok)
	verifier.failure = storage.ErrDBIsClosed
	defer func() { verifier.failure = nil }()
	before := verifier.calls
	_, err = s.finality.readD01CanonicalOriginal(history.states, 2, native.budget)
	require.Greater(t, verifier.calls, before, "bounded canonical result proof reader was called")
	require.ErrorIs(t, err, storage.ErrDBIsClosed)
	require.ErrorIs(t, err, vm.ErrDRWAExecution)
	require.Equal(t, vm.DRWANodeLocal, vm.ClassOfDRWAError(err))
	after, count := qualSP224State(t, w.store)
	require.Equal(t, root, after)
	require.Equal(t, journal, count)
}
