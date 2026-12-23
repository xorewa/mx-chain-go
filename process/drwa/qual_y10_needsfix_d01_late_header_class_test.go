package drwa

import (
	"bytes"
	"testing"

	"github.com/multiversx/mx-chain-core-go/data"
	"github.com/multiversx/mx-chain-go/storage"
	"github.com/multiversx/mx-chain-go/vm"
	"github.com/stretchr/testify/require"
)

type y10D01NthHeaderFault struct {
	*qualR24S03SelectedStateFixture
	target []byte
	calls  int
	failAt int
}

func (f *y10D01NthHeaderFault) Header(shard uint32, hash []byte) (data.HeaderHandler, error) {
	if bytes.Equal(hash, f.target) {
		f.calls++
		if f.failAt != 0 && f.calls == f.failAt {
			return nil, storage.ErrDBIsClosed
		}
	}
	return f.qualR24S03SelectedStateFixture.Header(shard, hash)
}

func TestY10D01CanonicalOriginalKeepsLateNativeHeaderFault(t *testing.T) {
	history := &qualR24S03HistoryFixture{}
	s, w, _ := qualFresh19D01NativeWithHistory(t, "synthetic-sp2-03-programme-1", 0, false, false, history)
	source, ok := s.finality.args.Source.(*sp222Source)
	require.True(t, ok)
	s.finality.args.RecipientEvidenceBytes = qualEvidenceLimitsForS03Test()
	native := &y10D01NthHeaderFault{qualR24S03SelectedStateFixture: &qualR24S03SelectedStateFixture{
		sp222Source: source, states: history.states, budget: qualEvidenceLimitsForS03Test() / 2},
		target: bytes.Clone(history.want.Origin)}
	s.finality.args.Source = native
	root, journal := qualSP224State(t, w.store)
	root = bytes.Clone(root)
	control, err := s.finality.readD01CanonicalOriginal(history.states, 2, native.budget)
	require.NoError(t, err)
	require.Equal(t, history.want, control)
	require.Equal(t, 1, native.calls, "the successful original transition fetches this source header at the final execution check")
	native.failAt = native.calls
	native.calls = 0
	_, err = s.finality.readD01CanonicalOriginal(history.states, 2, native.budget)
	require.Equal(t, native.failAt, native.calls, "late native header read was reached")
	require.ErrorIs(t, err, storage.ErrDBIsClosed)
	require.ErrorIs(t, err, vm.ErrDRWAExecution)
	require.Equal(t, vm.DRWANodeLocal, vm.ClassOfDRWAError(err))
	after, count := qualSP224State(t, w.store)
	require.Equal(t, root, after)
	require.Equal(t, journal, count)
}

func TestY10D01CanonicalOriginalKeepsProofedCarrierHeaderFault(t *testing.T) {
	history := &qualR24S03HistoryFixture{}
	s, w, _ := qualFresh19D01NativeWithHistory(t, "synthetic-sp2-03-programme-1", 0, false, false, history)
	source, ok := s.finality.args.Source.(*sp222Source)
	require.True(t, ok)
	s.finality.args.RecipientEvidenceBytes = qualEvidenceLimitsForS03Test()
	native := &y10D01NthHeaderFault{qualR24S03SelectedStateFixture: &qualR24S03SelectedStateFixture{
		sp222Source: source, states: history.states, budget: qualEvidenceLimitsForS03Test() / 2},
		target: bytes.Clone(history.want.Carrying)}
	s.finality.args.Source = native
	root, journal := qualSP224State(t, w.store)
	root = bytes.Clone(root)
	control, err := s.finality.readD01CanonicalOriginal(history.states, 2, native.budget)
	require.NoError(t, err)
	require.Equal(t, history.want, control)
	require.Positive(t, native.calls, "the valid original transition fetches the carrier header")
	native.failAt = 1
	native.calls = 0
	_, err = s.finality.readD01CanonicalOriginal(history.states, 2, native.budget)
	require.Equal(t, 1, native.calls, "proofed carrier fetch reached the native source")
	require.ErrorIs(t, err, storage.ErrDBIsClosed)
	require.ErrorIs(t, err, vm.ErrDRWAExecution)
	require.Equal(t, vm.DRWANodeLocal, vm.ClassOfDRWAError(err))
	after, count := qualSP224State(t, w.store)
	require.Equal(t, root, after)
	require.Equal(t, journal, count)
}
