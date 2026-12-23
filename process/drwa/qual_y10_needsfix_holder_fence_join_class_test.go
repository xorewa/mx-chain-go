package drwa

import (
	"bytes"
	"testing"

	"github.com/multiversx/mx-chain-go/state"
	"github.com/multiversx/mx-chain-go/vm"
	vmcommon "github.com/multiversx/mx-chain-vm-common-go"
	"github.com/stretchr/testify/require"
)

type y10HolderFenceJournalChange struct {
	state.AccountsAdapter
	key     []byte
	touched bool
}

func (s *y10HolderFenceJournalChange) JournalLen() int {
	n := s.AccountsAdapter.JournalLen()
	if s.touched {
		return n + 1
	}
	return n
}

func (s *y10HolderFenceJournalChange) GetExistingAccount(address []byte) (vmcommon.AccountHandler, error) {
	a, err := s.AccountsAdapter.GetExistingAccount(address)
	if err != nil {
		return nil, err
	}
	return &y10HolderFenceJournalAccount{UserAccountHandler: a.(state.UserAccountHandler), store: s}, nil
}

type y10HolderFenceJournalAccount struct {
	state.UserAccountHandler
	store *y10HolderFenceJournalChange
}

func (a *y10HolderFenceJournalAccount) RetrieveValue(key []byte) ([]byte, uint32, error) {
	if bytes.Equal(key, a.store.key) {
		a.store.touched = true
	}
	return a.UserAccountHandler.RetrieveValue(key)
}

func TestY10HolderFenceKeepsJoinedNativeContextChange(t *testing.T) {
	f := qualRequalNew(t, 0, "OPEN")
	f.start()
	token := f.genesis.body.token
	g := f.node.gate
	hash, _, err := g.VerifyCurrentEpoch(token, 1)
	require.NoError(t, err)
	root, journal := qualSP224State(t, f.node.store)
	root = bytes.Clone(root)
	key, err := recoveryRecordKey(g.codec, token)
	require.NoError(t, err)
	base := f.node.store.AccountsAdapter
	fault := &y10HolderFenceJournalChange{AccountsAdapter: base, key: key}
	f.node.store.AccountsAdapter = fault
	defer func() { f.node.store.AccountsAdapter = base }()
	sourceErr := g.VerifyRecoveryClosureFence(token, 1, hash)
	require.True(t, fault.touched, "recovery verification reached the native account")
	require.ErrorIs(t, sourceErr, vm.ErrDRWAExecution)
	require.ErrorIs(t, sourceErr, errCurrentLocalDependency)
	fault.touched = false
	err = g.VerifyHolderDecisionFence(token, 1)
	require.True(t, fault.touched, "the real recovery head read reached the native account")
	require.ErrorIs(t, err, vm.ErrDRWAExecution)
	require.Equal(t, vm.DRWANodeLocal, vm.ClassOfDRWAError(err))
	require.ErrorIs(t, err, errCurrentLocalDependency)
	f.node.store.AccountsAdapter = base
	after, count := qualSP224State(t, f.node.store)
	require.Equal(t, root, after)
	require.Equal(t, journal, count)
}
