package drwa

import (
	"bytes"
	"errors"
	"testing"

	"github.com/multiversx/mx-chain-core-go/core"
	"github.com/multiversx/mx-chain-go/state"
	"github.com/multiversx/mx-chain-go/vm"
	vmcommon "github.com/multiversx/mx-chain-vm-common-go"
	"github.com/stretchr/testify/require"
)

type y14R59CreditReadStore struct {
	state.AccountsAdapter
	key   []byte
	fault error
}

func (s *y14R59CreditReadStore) GetExistingAccount(address []byte) (vmcommon.AccountHandler, error) {
	account, err := s.AccountsAdapter.GetExistingAccount(address)
	if err != nil || !bytes.Equal(address, core.SystemAccountAddress) {
		return account, err
	}
	return &y14R59CreditReadAccount{UserAccountHandler: account.(state.UserAccountHandler), store: s}, nil
}

type y14R59CreditReadAccount struct {
	state.UserAccountHandler
	store *y14R59CreditReadStore
}

func (a *y14R59CreditReadAccount) RetrieveValue(key []byte) ([]byte, uint32, error) {
	if bytes.Equal(key, a.store.key) {
		return nil, 0, a.store.fault
	}
	return a.UserAccountHandler.RetrieveValue(key)
}

// A local failure reading the canonical native credit must stop this node.
// Replacing it with an effectivity refusal would allow a different node to
// read the credit and split the decision.
func TestY14R59RootCreditReadPreservesLocalClassAndCause(t *testing.T) {
	meta := newSP222Node(t, core.MetachainShardId, true)
	selection, _ := x54TestOnlyRootSelection(t)
	x54TestOnlyAssignCreditKeys(&selection.selected)
	writer, _ := x54RootWriter(t, meta.store, selection)
	built, err := writer.selected()
	require.NoError(t, err)

	cause := errors.New("test-only native credit read unavailable")
	fault := vm.DRWALocalRecordFault("test-only native credit read", cause)
	writer.codec.state.accounts = &y14R59CreditReadStore{
		AccountsAdapter: meta.store,
		key:             built.selected.CreditKeys[0],
		fault:           fault,
	}
	_, _, _, err = (&RootNativeAckCredit{writer: writer}).read(built, RootFenceDisseminating)
	require.ErrorIs(t, err, cause)
	require.Equal(t, vm.DRWANodeLocal, vm.ClassOfDRWAError(err))
}
