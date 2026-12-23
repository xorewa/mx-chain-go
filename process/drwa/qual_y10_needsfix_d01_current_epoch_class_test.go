package drwa

import (
	"bytes"
	"testing"

	"github.com/multiversx/mx-chain-go/storage"
	"github.com/multiversx/mx-chain-go/vm"
	"github.com/stretchr/testify/require"
)

func TestY10D01OriginalCurrentEpochKeepsNativeReadFault(t *testing.T) {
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
	fault := &sp238FaultStore{AccountsAdapter: adapter, failure: storage.ErrDBIsClosed, failRead: 1}
	w.store.AccountsAdapter = &sp238SWritableFaultStore{fault}
	defer func() { w.store.AccountsAdapter = adapter }()
	_, err = s.readNativeOriginalCurrentization(w.ctx, request, native)
	require.Equal(t, 1, fault.reads, "native current epoch reads the local store")
	require.ErrorIs(t, err, storage.ErrDBIsClosed)
	require.ErrorIs(t, err, vm.ErrDRWAExecution)
	require.Equal(t, vm.DRWANodeLocal, vm.ClassOfDRWAError(err))
	w.store.AccountsAdapter = adapter
	after, count := qualSP224State(t, w.store)
	require.Equal(t, root, after)
	require.Equal(t, journal, count)
}

func TestY10D01RetainedCurrentEpochKeepsNativeReadFault(t *testing.T) {
	s, w, request := qualFresh19D01Native(t, false)
	s.canonical = w.current
	root, journal := qualSP224State(t, w.store)
	root = bytes.Clone(root)
	require.NoError(t, s.checkRetainedCurrentization(w.ctx, request))
	adapter := w.store.AccountsAdapter
	fault := &sp238FaultStore{AccountsAdapter: adapter, failure: storage.ErrDBIsClosed, failRead: 1}
	w.store.AccountsAdapter = &sp238SWritableFaultStore{fault}
	defer func() { w.store.AccountsAdapter = adapter }()
	refusal := s.checkRetainedCurrentization(w.ctx, request)
	require.Equal(t, 1, fault.reads, "retained current epoch reads the local store")
	require.ErrorIs(t, refusal, storage.ErrDBIsClosed)
	require.ErrorIs(t, refusal, vm.ErrDRWAExecution)
	require.Equal(t, vm.DRWANodeLocal, vm.ClassOfDRWAError(refusal))
	w.store.AccountsAdapter = adapter
	after, count := qualSP224State(t, w.store)
	require.Equal(t, root, after)
	require.Equal(t, journal, count)
}
