package drwa

import (
	"bytes"
	"testing"

	"github.com/multiversx/mx-chain-go/state"
	"github.com/multiversx/mx-chain-go/storage"
	"github.com/multiversx/mx-chain-go/vm"
	"github.com/stretchr/testify/require"
)

type y10D01RootReadFault struct {
	state.AccountsAdapter
	calls int
}

func (a *y10D01RootReadFault) RootHash() ([]byte, error) {
	a.calls++
	return nil, storage.ErrDBIsClosed
}

func TestY10D01ReadOnlyRootFaultKeepsClass(t *testing.T) {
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
	after, count := qualSP224State(t, w.store)
	require.Equal(t, root, after)
	require.Equal(t, journal, count)

	fault := &y10D01RootReadFault{AccountsAdapter: s.finality.args.Accounts}
	s.finality.args.Accounts = fault
	refusal := s.verifyNativeOriginalCurrentization(w.ctx, request, native)
	require.Equal(t, 1, fault.calls, "the native accounts root was read")
	require.ErrorIs(t, refusal, storage.ErrDBIsClosed)
	require.ErrorIs(t, refusal, vm.ErrDRWAExecution)
	require.Equal(t, vm.DRWANodeLocal, vm.ClassOfDRWAError(refusal))
	after, count = qualSP224State(t, w.store)
	require.Equal(t, root, after)
	require.Equal(t, journal, count)
}
