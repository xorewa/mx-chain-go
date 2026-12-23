package drwa

import (
	"bytes"
	"testing"

	"github.com/multiversx/mx-chain-go/common"
	"github.com/multiversx/mx-chain-go/state"
	"github.com/multiversx/mx-chain-go/storage"
	"github.com/multiversx/mx-chain-go/vm"
	"github.com/stretchr/testify/require"
)

type y10D01NodeStoreFault struct {
	common.StorageManager
	calls, failAt int
}

func (m *y10D01NodeStoreFault) Get(key []byte) ([]byte, error) {
	m.calls++
	if m.failAt != 0 && m.calls == m.failAt {
		return nil, storage.ErrDBIsClosed
	}
	return m.StorageManager.Get(key)
}

type y10D01NodeTrieFault struct {
	common.Trie
	manager *y10D01NodeStoreFault
}

func (t *y10D01NodeTrieFault) GetStorageManager() common.StorageManager {
	return t.manager
}

type y10D01NodeAccountsFault struct {
	state.AccountsAdapter
	manager *y10D01NodeStoreFault
}

func (a *y10D01NodeAccountsFault) GetTrie(root []byte) (common.Trie, error) {
	main, err := a.AccountsAdapter.GetTrie(root)
	if err != nil {
		return nil, err
	}
	a.manager.StorageManager = main.GetStorageManager()
	return &y10D01NodeTrieFault{Trie: main, manager: a.manager}, nil
}

func TestY10D01OriginalDataItemKeepsNativeNodeStoreFault(t *testing.T) {
	history := &qualR24S03HistoryFixture{}
	s, w, request := qualFresh19D01NativeWithHistory(t, "synthetic-sp2-03-programme-1", 0, false, false, history)
	prior := s.finality.holderPrior
	current, _, err := w.gate.verifiedCurrentEpoch(request.Binding.Token, request.Binding.CEBEpoch)
	require.NoError(t, err)
	activationKey, activation, _, err := s.admission.inputs().nativeCurrent.nativeActivationParent(request.Binding.Token)
	require.NoError(t, err)
	root, journal := qualSP224State(t, w.store)
	root = bytes.Clone(root)
	match, err := prior.d01OriginalStateAt(history.states[0].Root, current, activationKey, activation)
	require.NoError(t, err)
	require.True(t, match)
	accounts := prior.codec.state.accounts
	manager := &y10D01NodeStoreFault{}
	prior.codec.state.accounts = &y10D01NodeAccountsFault{AccountsAdapter: accounts, manager: manager}
	defer func() { prior.codec.state.accounts = accounts }()
	var beforeItem, afterItem int
	err = prior.withNativeSystemTrieMode(history.states[0].Root, true, true, func(tracker state.DataTrieTracker) error {
		_, _, e := tracker.RetrieveValue(current.keys[0])
		if e != nil {
			return e
		}
		_, _, e = tracker.RetrieveValue(activationKey)
		if e != nil {
			return e
		}
		beforeItem = manager.calls
		_, _, e = tracker.RetrieveValue(current.keys[1])
		afterItem = manager.calls
		return e
	})
	require.NoError(t, err)
	require.Greater(t, afterItem, beforeItem, "the third authenticated item reaches native node storage")
	manager.calls, manager.failAt = 0, beforeItem+1
	_, err = prior.d01OriginalStateAt(history.states[0].Root, current, activationKey, activation)
	require.Equal(t, manager.failAt, manager.calls, "native third-item lookup reached the selected node")
	require.ErrorIs(t, err, storage.ErrDBIsClosed)
	require.ErrorIs(t, err, vm.ErrDRWAExecution)
	require.Equal(t, vm.DRWANodeLocal, vm.ClassOfDRWAError(err))
	after, count := qualSP224State(t, w.store)
	require.Equal(t, root, after)
	require.Equal(t, journal, count)
}

func TestY10D01RetainedParentItemKeepsNativeNodeStoreFault(t *testing.T) {
	s, w, request := qualFresh19D01Native(t, false)
	s.canonical = w.current
	require.NoError(t, s.checkRetainedCurrentization(w.ctx, request))
	root, journal := qualSP224State(t, w.store)
	root = bytes.Clone(root)
	base := w.store.AccountsAdapter
	manager := &y10D01NodeStoreFault{}
	w.store.AccountsAdapter = &y10D01NodeAccountsFault{AccountsAdapter: base, manager: manager}
	defer func() { w.store.AccountsAdapter = base }()
	require.NoError(t, s.checkRetainedCurrentization(w.ctx, request))
	require.Positive(t, manager.calls, "retained parent item traverses authenticated native nodes")
	lastRead := manager.calls
	manager.calls, manager.failAt = 0, lastRead
	err := s.checkRetainedCurrentization(w.ctx, request)
	require.Equal(t, lastRead, manager.calls, "the last native node read belongs to the retained parent item")
	require.ErrorIs(t, err, storage.ErrDBIsClosed)
	require.ErrorIs(t, err, vm.ErrDRWAExecution)
	require.Equal(t, vm.DRWANodeLocal, vm.ClassOfDRWAError(err))
	w.store.AccountsAdapter = base
	after, count := qualSP224State(t, w.store)
	require.Equal(t, root, after)
	require.Equal(t, journal, count)
}
