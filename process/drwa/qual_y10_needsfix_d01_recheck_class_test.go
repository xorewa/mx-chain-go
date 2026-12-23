package drwa

import (
	"bytes"
	"testing"

	"github.com/multiversx/mx-chain-go/state"
	"github.com/multiversx/mx-chain-go/storage"
	"github.com/multiversx/mx-chain-go/vm"
	vmcommon "github.com/multiversx/mx-chain-vm-common-go"
	"github.com/stretchr/testify/require"
)

type y10D01NthActivationFault struct {
	state.AccountsAdapter
	key           []byte
	reads, failAt int
}

func (s *y10D01NthActivationFault) GetExistingAccount(address []byte) (vmcommon.AccountHandler, error) {
	a, err := s.AccountsAdapter.GetExistingAccount(address)
	if err != nil {
		return nil, err
	}
	return &y10D01NthActivationAccount{UserAccountHandler: a.(state.UserAccountHandler), store: s}, nil
}

type y10D01NthActivationAccount struct {
	state.UserAccountHandler
	store *y10D01NthActivationFault
}

func (a *y10D01NthActivationAccount) RetrieveValue(key []byte) ([]byte, uint32, error) {
	if bytes.Equal(key, a.store.key) {
		a.store.reads++
		if a.store.reads == a.store.failAt {
			return nil, 0, storage.ErrDBIsClosed
		}
	}
	return a.UserAccountHandler.RetrieveValue(key)
}

func TestY10D01RetainedRecheckKeepsActivationReadFault(t *testing.T) {
	s, w, request := qualFresh19D01Native(t, false)
	s.canonical = w.current
	require.NoError(t, s.checkRetainedCurrentization(w.ctx, request))
	root, journal := qualSP224State(t, w.store)
	root = bytes.Clone(root)
	base := w.store.AccountsAdapter
	fault := &y10D01NthActivationFault{AccountsAdapter: base,
		key: append([]byte(registrationActivationPrefix), request.Binding.Token...), failAt: 2}
	w.store.AccountsAdapter = fault
	defer func() { w.store.AccountsAdapter = base }()
	err := s.checkRetainedCurrentization(w.ctx, request)
	require.Equal(t, 2, fault.reads, "the second activation read is the retained binding recheck")
	require.ErrorIs(t, err, storage.ErrDBIsClosed)
	require.ErrorIs(t, err, vm.ErrDRWAExecution)
	require.Equal(t, vm.DRWANodeLocal, vm.ClassOfDRWAError(err))
	w.store.AccountsAdapter = base
	after, count := qualSP224State(t, w.store)
	require.Equal(t, root, after)
	require.Equal(t, journal, count)
}
