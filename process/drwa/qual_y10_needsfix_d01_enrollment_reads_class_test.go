package drwa

import (
	"bytes"
	"testing"

	"github.com/multiversx/mx-chain-go/storage"
	"github.com/multiversx/mx-chain-go/vm"
	"github.com/stretchr/testify/require"
)

func TestY10D01RetainedStatementKeepsNativeStoreFault(t *testing.T) {
	s, w, request := qualFresh19D01Native(t, false)
	s.canonical = w.current
	root, journal := qualSP224State(t, w.store)
	root = bytes.Clone(root)
	require.NoError(t, s.checkRetainedCurrentization(w.ctx, request))
	adapter := w.store.AccountsAdapter
	fault := &sp238FaultStore{AccountsAdapter: adapter, failure: storage.ErrDBIsClosed}
	w.store.AccountsAdapter = &sp238SWritableFaultStore{fault}
	defer func() { w.store.AccountsAdapter = adapter }()

	current, deps, err := w.gate.verifiedCurrentEpoch(request.Binding.Token, request.Binding.CEBEpoch)
	require.NoError(t, err)
	binding, err := s.admission.nativeCurrentBinding(s.admission.inputs(), w.ctx, current, deps)
	require.NoError(t, err)
	ceb, err := decodeCEB(s.reader.gate.codec, current.body)
	require.NoError(t, err)
	scope, err := s.admission.currentEnrollmentBinding(binding, current, ceb)
	require.NoError(t, err)
	beforeStatement := fault.reads
	_, _, err = s.reader.currentStatement(scope)
	require.NoError(t, err)
	require.Greater(t, fault.reads, beforeStatement, "enrollment statement has a native data read")

	fault.reads = 0
	fault.failRead = beforeStatement + 1
	refusal := s.checkRetainedCurrentization(w.ctx, request)
	require.Equal(t, fault.failRead, fault.reads, "fault reached the first enrollment statement read")
	require.ErrorIs(t, refusal, storage.ErrDBIsClosed)
	require.ErrorIs(t, refusal, vm.ErrDRWAExecution)
	require.Equal(t, vm.DRWANodeLocal, vm.ClassOfDRWAError(refusal))
	w.store.AccountsAdapter = adapter
	after, count := qualSP224State(t, w.store)
	require.Equal(t, root, after)
	require.Equal(t, journal, count)
}
