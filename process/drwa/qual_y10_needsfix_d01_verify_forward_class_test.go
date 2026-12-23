package drwa

import (
	"bytes"
	"testing"

	"github.com/multiversx/mx-chain-go/storage"
	"github.com/multiversx/mx-chain-go/vm"
	"github.com/stretchr/testify/require"
)

func TestY10D01VerifierKeepsNativeHeaderFault(t *testing.T) {
	history := &qualR24S03HistoryFixture{}
	s, w, request := qualFresh19D01NativeWithHistory(t, "synthetic-sp2-03-programme-1", 0, false, false, history)
	source, ok := s.finality.args.Source.(*sp222Source)
	require.True(t, ok)
	s.finality.args.RecipientEvidenceBytes = qualEvidenceLimitsForS03Test()
	native := &qualR24S03SelectedStateFixture{sp222Source: source, states: history.states,
		budget: qualEvidenceLimitsForS03Test() / 2}
	s.finality.args.Source = native
	s.replicas = &qualR24S03HaltReplica{}
	root, journal := qualSP224State(t, w.store)
	root = bytes.Clone(root)
	require.NoError(t, s.verifyNativeOriginalCurrentization(w.ctx, request, native))
	source.failure = storage.ErrDBIsClosed
	before := len(source.asked)
	refusal := s.verifyNativeOriginalCurrentization(w.ctx, request, native)
	require.Equal(t, before+1, len(source.asked), "native original verifier reaches the header supplier")
	require.ErrorIs(t, refusal, storage.ErrDBIsClosed)
	require.ErrorIs(t, refusal, vm.ErrDRWAExecution)
	require.Equal(t, vm.DRWANodeLocal, vm.ClassOfDRWAError(refusal))
	after, count := qualSP224State(t, w.store)
	require.Equal(t, root, after)
	require.Equal(t, journal, count)
}
