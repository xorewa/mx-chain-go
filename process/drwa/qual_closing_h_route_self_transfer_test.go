package drwa

import (
	"bytes"
	"math/big"
	"testing"

	vmcommon "github.com/multiversx/mx-chain-vm-common-go"
	"github.com/stretchr/testify/require"
)

// A transfer from an account to itself must be given one account object for
// both sides. A resolver that loads the same account twice and hands over two
// copies would let the debit and the credit be saved from different copies.
// The route refuses that request, and the balance is what it was. (The
// refusal comes from the route's guard on its account view, before the
// explicit same-account comparison in run is reached.)
func TestQualClosingRouteRefusesTwoCopiesOfOneAccount(t *testing.T) {
	f := routeOperationFixture(t)
	f.input.RecipientAddr = bytes.Clone(f.source)
	owner, err := NewRollbackContainment(f.store)
	require.NoError(t, err)
	gate := &routeOperationTestGate{check: func(string, []byte, *vmcommon.ParsedESDTTransfers, *vmcommon.ContractCallInput) error { return nil }}

	// With one object for both sides the self-transfer is admitted.
	require.NoError(t, owner.Execute(func() (*vmcommon.VMOutput, error) {
		out, _, e := f.operation(t).execute(f.input, gate, f.resolve)
		return out, e
	}))
	require.Equal(t, big.NewInt(100), f.balance(t, f.source))
	require.NoError(t, owner.Abort())

	owner, err = NewRollbackContainment(f.store)
	require.NoError(t, err)
	copies := func(accounts vmcommon.AccountsAdapter, input *vmcommon.ContractCallInput) (vmcommon.UserAccountHandler, vmcommon.UserAccountHandler, error) {
		first, e := accounts.LoadAccount(input.CallerAddr)
		if e != nil {
			return nil, nil, e
		}
		second, e := accounts.LoadAccount(input.RecipientAddr)
		if e != nil {
			return nil, nil, e
		}
		require.NotSame(t, first, second)
		return first.(vmcommon.UserAccountHandler), second.(vmcommon.UserAccountHandler), nil
	}
	err = owner.Execute(func() (*vmcommon.VMOutput, error) {
		out, _, e := f.operation(t).execute(f.input, gate, copies)
		require.Nil(t, out)
		return out, e
	})
	require.ErrorIs(t, err, errRouteNativeGuard)
	require.Equal(t, big.NewInt(100), f.balance(t, f.source))
}
