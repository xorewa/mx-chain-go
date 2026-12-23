package drwa

import (
	"bytes"
	"testing"

	"github.com/multiversx/mx-chain-go/storage"
	"github.com/multiversx/mx-chain-go/vm"
	"github.com/stretchr/testify/require"
)

func TestY10D01SelectedHistoryStoreFaultKeepsClass(t *testing.T) {
	history := &qualR24S03HistoryFixture{}
	s, w, request := qualFresh19D01NativeWithHistory(t, "synthetic-sp2-03-programme-1", 0, false, false, history)
	source, ok := s.finality.args.Source.(*sp222Source)
	require.True(t, ok)
	s.finality.args.RecipientEvidenceBytes = qualEvidenceLimitsForS03Test()
	native := &qualR24S03HaltSelectedStates{qualR24S03SelectedStateFixture: &qualR24S03SelectedStateFixture{
		sp222Source: source, states: history.states, budget: qualEvidenceLimitsForS03Test() / 2,
	}}
	s.finality.args.Source = native
	s.replicas = &qualR24S03HaltReplica{}
	root, journal := qualSP224State(t, w.store)
	root = bytes.Clone(root)
	unchanged := func() {
		t.Helper()
		after, count := qualSP224State(t, w.store)
		require.Equal(t, root, after)
		require.Equal(t, journal, count)
	}
	control, err := s.readNativeOriginalCurrentization(w.ctx, request, native)
	require.NoError(t, err)
	require.Equal(t, history.want, control)
	unchanged()

	// The product supplier reads selected native history from the persisted
	// trie. This fault-only adapter supplies its storage-close result at the
	// same interface, without changing a selected header or native record.
	native.failure = storage.ErrDBIsClosed
	beforeCalls := native.calls
	_, err = s.readNativeOriginalCurrentization(w.ctx, request, native)
	require.Equal(t, beforeCalls+1, native.calls)
	require.ErrorIs(t, err, storage.ErrDBIsClosed)
	require.ErrorIs(t, err, vm.ErrDRWAExecution)
	require.Equal(t, vm.DRWANodeLocal, vm.ClassOfDRWAError(err))
	unchanged()
}
