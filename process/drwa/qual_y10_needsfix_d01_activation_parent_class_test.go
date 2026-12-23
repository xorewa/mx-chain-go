package drwa

import (
	"bytes"
	"testing"

	"github.com/multiversx/mx-chain-go/storage"
	"github.com/multiversx/mx-chain-go/vm"
	"github.com/stretchr/testify/require"
)

func TestY10D01OriginalActivationParentKeepsNativeReadFault(t *testing.T) {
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
	adapter := w.store.AccountsAdapter
	fault := &sp238FaultStore{AccountsAdapter: adapter, failure: storage.ErrDBIsClosed}
	w.store.AccountsAdapter = &sp238SWritableFaultStore{fault}
	defer func() { w.store.AccountsAdapter = adapter }()
	_, _, err = w.gate.verifiedCurrentEpoch(request.Binding.Token, request.Binding.CEBEpoch)
	require.NoError(t, err)
	currentReads := fault.reads
	require.Positive(t, currentReads)
	fault.reads = 0
	fault.failRead = currentReads + 1
	_, err = s.readNativeOriginalCurrentization(w.ctx, request, native)
	require.Equal(t, fault.failRead, fault.reads, "the next native read is the activation parent")
	require.ErrorIs(t, err, storage.ErrDBIsClosed)
	require.ErrorIs(t, err, vm.ErrDRWAExecution)
	require.Equal(t, vm.DRWANodeLocal, vm.ClassOfDRWAError(err))
	w.store.AccountsAdapter = adapter
	after, count := qualSP224State(t, w.store)
	require.Equal(t, root, after)
	require.Equal(t, journal, count)
}
