package drwa

import (
	"bytes"
	"testing"

	"github.com/multiversx/mx-chain-go/storage"
	"github.com/multiversx/mx-chain-go/vm"
	"github.com/stretchr/testify/require"
)

func TestY10D01OriginalSelectionKeepsNativeRootFault(t *testing.T) {
	history := &qualR24S03HistoryFixture{}
	s, w, request := qualFresh19D01NativeWithHistory(t, "synthetic-sp2-03-programme-1", 0, false, false, history)
	prior := s.finality.holderPrior
	current, _, err := w.gate.verifiedCurrentEpoch(request.Binding.Token, request.Binding.CEBEpoch)
	require.NoError(t, err)
	activationKey, activation, _, err := s.admission.inputs().nativeCurrent.nativeActivationParent(request.Binding.Token)
	require.NoError(t, err)
	root, journal := qualSP224State(t, w.store)
	root = bytes.Clone(root)
	origin, err := prior.selectD01OriginalState(history.states, current, activationKey, activation)
	require.NoError(t, err)
	require.Equal(t, 2, origin)

	accounts := prior.codec.state.accounts
	fault := &y10D01RootReadFault{AccountsAdapter: accounts}
	prior.codec.state.accounts = fault
	defer func() { prior.codec.state.accounts = accounts }()
	_, err = prior.d01OriginalStateAt(history.states[0].Root, current, activationKey, activation)
	require.Equal(t, 1, fault.calls)
	require.ErrorIs(t, err, storage.ErrDBIsClosed, "the detached native root reader returns its store cause")
	fault.calls = 0
	origin, err = prior.selectD01OriginalState(history.states, current, activationKey, activation)
	require.Equal(t, 1, fault.calls)
	require.Equal(t, -1, origin)
	require.ErrorIs(t, err, storage.ErrDBIsClosed)
	require.ErrorIs(t, err, vm.ErrDRWAExecution)
	require.Equal(t, vm.DRWANodeLocal, vm.ClassOfDRWAError(err))
	after, count := qualSP224State(t, w.store)
	require.Equal(t, root, after)
	require.Equal(t, journal, count)
}
