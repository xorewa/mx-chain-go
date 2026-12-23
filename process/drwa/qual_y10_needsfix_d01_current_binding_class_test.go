package drwa

import (
	"bytes"
	"testing"

	"github.com/multiversx/mx-chain-go/storage"
	"github.com/multiversx/mx-chain-go/vm"
	"github.com/stretchr/testify/require"
)

func TestY10D01RetainedBindingKeepsNativeDomainReadFault(t *testing.T) {
	s, w, request := qualFresh19D01Native(t, false)
	s.canonical = w.current
	root, journal := qualSP224State(t, w.store)
	root = bytes.Clone(root)
	require.NoError(t, s.checkRetainedCurrentization(w.ctx, request))
	adapter := w.store.AccountsAdapter
	fault := &sp238FaultStore{AccountsAdapter: adapter, failure: storage.ErrDBIsClosed}
	w.store.AccountsAdapter = &sp238SWritableFaultStore{fault}
	defer func() { w.store.AccountsAdapter = adapter }()
	_, _, err := w.gate.verifiedCurrentEpoch(request.Binding.Token, request.Binding.CEBEpoch)
	require.NoError(t, err)
	currentReads := fault.reads
	require.Positive(t, currentReads)
	fault.reads = 0
	fault.failRead = currentReads + 1
	refusal := s.checkRetainedCurrentization(w.ctx, request)
	require.Equal(t, fault.failRead, fault.reads, "the next native read is the binding network domain")
	require.ErrorIs(t, refusal, storage.ErrDBIsClosed)
	require.ErrorIs(t, refusal, vm.ErrDRWAExecution)
	require.Equal(t, vm.DRWANodeLocal, vm.ClassOfDRWAError(refusal))
	w.store.AccountsAdapter = adapter
	after, count := qualSP224State(t, w.store)
	require.Equal(t, root, after)
	require.Equal(t, journal, count)
}
