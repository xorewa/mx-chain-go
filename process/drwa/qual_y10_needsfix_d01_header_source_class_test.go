package drwa

import (
	"bytes"
	"testing"

	"github.com/multiversx/mx-chain-go/storage"
	"github.com/multiversx/mx-chain-go/vm"
	"github.com/stretchr/testify/require"
)

func TestY10D01CanonicalOriginalKeepsNativeHeaderFault(t *testing.T) {
	history := &qualR24S03HistoryFixture{}
	s, w, request := qualFresh19D01NativeWithHistory(t, "synthetic-sp2-03-programme-1", 0, false, false, history)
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
	_, err = s.readNativeOriginalCurrentization(w.ctx, request, native)
	require.NoError(t, err)

	source.failure = storage.ErrDBIsClosed
	before := len(source.asked)
	_, err = s.finality.fetch(s.finality.args.SelfShardID, history.states[0].Header)
	require.Equal(t, before+1, len(source.asked))
	require.ErrorIs(t, err, storage.ErrDBIsClosed, "native header supplier returns its store cause")
	before = len(source.asked)
	_, err = s.finality.readD01CanonicalOriginal(history.states, 2, native.budget)
	require.Equal(t, before+1, len(source.asked), "canonical original reads the candidate header")
	require.ErrorIs(t, err, storage.ErrDBIsClosed)
	require.ErrorIs(t, err, vm.ErrDRWAExecution)
	require.Equal(t, vm.DRWANodeLocal, vm.ClassOfDRWAError(err))
	after, count := qualSP224State(t, w.store)
	require.Equal(t, root, after)
	require.Equal(t, journal, count)
}

func TestY10D01OriginalForwardKeepsNativeHeaderFault(t *testing.T) {
	history := &qualR24S03HistoryFixture{}
	s, w, request := qualFresh19D01NativeWithHistory(t, "synthetic-sp2-03-programme-1", 0, false, false, history)
	source, ok := s.finality.args.Source.(*sp222Source)
	require.True(t, ok)
	s.finality.args.RecipientEvidenceBytes = qualEvidenceLimitsForS03Test()
	native := &qualR24S03SelectedStateFixture{sp222Source: source, states: history.states,
		budget: qualEvidenceLimitsForS03Test() / 2}
	s.finality.args.Source = native
	root, journal := qualSP224State(t, w.store)
	root = bytes.Clone(root)
	control, err := s.readNativeOriginalCurrentization(w.ctx, request, native)
	require.NoError(t, err)
	require.Equal(t, history.want, control)
	source.failure = storage.ErrDBIsClosed
	before := len(source.asked)
	_, err = s.readNativeOriginalCurrentization(w.ctx, request, native)
	require.Equal(t, before+1, len(source.asked), "original forwarding reads the candidate header")
	require.ErrorIs(t, err, storage.ErrDBIsClosed)
	require.ErrorIs(t, err, vm.ErrDRWAExecution)
	require.Equal(t, vm.DRWANodeLocal, vm.ClassOfDRWAError(err))
	after, count := qualSP224State(t, w.store)
	require.Equal(t, root, after)
	require.Equal(t, journal, count)
}
