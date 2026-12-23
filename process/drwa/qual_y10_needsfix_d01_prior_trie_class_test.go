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

type y10D01PriorTrieOpenFault struct {
	state.AccountsAdapter
	calls int
}

func (a *y10D01PriorTrieOpenFault) GetTrie([]byte) (common.Trie, error) {
	a.calls++
	return nil, storage.ErrDBIsClosed
}

func TestY10D01RetainedParentTrieOpenKeepsStoreCause(t *testing.T) {
	s, w, request := qualFresh19D01Native(t, false)
	s.canonical = w.current
	root, journal := qualSP224State(t, w.store)
	root = bytes.Clone(root)
	require.NoError(t, s.checkRetainedCurrentization(w.ctx, request))
	accounts := w.store.AccountsAdapter
	fault := &y10D01PriorTrieOpenFault{AccountsAdapter: accounts}
	w.store.AccountsAdapter = fault
	defer func() { w.store.AccountsAdapter = accounts }()
	refusal := s.checkRetainedCurrentization(w.ctx, request)
	require.Equal(t, 1, fault.calls, "retained currentization opens the native selected-parent trie")
	require.ErrorIs(t, refusal, storage.ErrDBIsClosed)
	require.ErrorIs(t, refusal, vm.ErrDRWAExecution)
	require.Equal(t, vm.DRWANodeLocal, vm.ClassOfDRWAError(refusal))
	after, count := qualSP224State(t, w.store)
	require.Equal(t, root, after)
	require.Equal(t, journal, count)
}
