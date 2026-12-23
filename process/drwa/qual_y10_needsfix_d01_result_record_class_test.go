package drwa

import (
	"bytes"
	"testing"

	"github.com/multiversx/mx-chain-go/storage"
	"github.com/multiversx/mx-chain-go/vm"
	"github.com/stretchr/testify/require"
)

type y10D01ResultRecordFault struct {
	*qualR24S03SelectedStateFixture
	calls int
	fail  bool
}

func (f *y10D01ResultRecordFault) ExecutionResult(hash []byte, epoch uint32) ([]byte, error) {
	f.calls++
	if f.fail {
		return nil, storage.ErrDBIsClosed
	}
	return f.qualR24S03SelectedStateFixture.ExecutionResult(hash, epoch)
}

func TestY10D01CanonicalOriginalKeepsResultRecordStoreFault(t *testing.T) {
	history := &qualR24S03HistoryFixture{}
	s, w, _ := qualFresh19D01NativeWithHistory(t, "synthetic-sp2-03-programme-1", 0, false, false, history)
	source, ok := s.finality.args.Source.(*sp222Source)
	require.True(t, ok)
	s.finality.args.RecipientEvidenceBytes = qualEvidenceLimitsForS03Test()
	native := &y10D01ResultRecordFault{qualR24S03SelectedStateFixture: &qualR24S03SelectedStateFixture{
		sp222Source: source, states: history.states, budget: qualEvidenceLimitsForS03Test() / 2}}
	s.finality.args.Source = native
	root, journal := qualSP224State(t, w.store)
	root = bytes.Clone(root)
	control, err := s.finality.readD01CanonicalOriginal(history.states, 2, native.budget)
	require.NoError(t, err)
	require.Equal(t, history.want, control)
	require.Positive(t, native.calls, "native result record was read in the valid transition")
	native.calls, native.fail = 0, true
	_, err = s.finality.readD01CanonicalOriginal(history.states, 2, native.budget)
	require.Equal(t, 1, native.calls, "canonical original reads the selected native result record")
	require.ErrorIs(t, err, storage.ErrDBIsClosed)
	require.ErrorIs(t, err, vm.ErrDRWAExecution)
	require.Equal(t, vm.DRWANodeLocal, vm.ClassOfDRWAError(err))
	after, count := qualSP224State(t, w.store)
	require.Equal(t, root, after)
	require.Equal(t, journal, count)
}
