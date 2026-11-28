package drwa

import (
	"bytes"
	"errors"
	"math/big"
	"testing"

	vmcommon "github.com/multiversx/mx-chain-vm-common-go"
	"github.com/stretchr/testify/require"
)

// closingGateCaller stands in for the native built-in function of one route
// operation. The route's gate and guard are the real ones; this caller only
// decides when the gate is consulted, which the native function is free to do.
type closingGateCaller struct {
	vmcommon.BuiltinFunctionWithESDTTransferGate
	call func(input *vmcommon.ContractCallInput, resolver vmcommon.ESDTTransferAccountResolver, gate vmcommon.ESDTTransferGate) error
	gate vmcommon.ESDTTransferGate
}

func (c *closingGateCaller) ProcessBuiltinFunctionWithESDTTransferGate(input *vmcommon.ContractCallInput,
	resolver vmcommon.ESDTTransferAccountResolver, gate vmcommon.ESDTTransferGate,
) (*vmcommon.VMOutput, *vmcommon.ParsedESDTTransfers, error) {
	c.gate = gate
	return nil, nil, c.call(input, resolver, gate)
}

type closingCountingGate struct{ checks int }

func (*closingCountingGate) Classify(string, [][]byte) (bool, error) { return true, nil }
func (g *closingCountingGate) CheckTransfer(string, []byte, *vmcommon.ParsedESDTTransfers, *vmcommon.ContractCallInput) error {
	g.checks++
	return nil
}
func (g *closingCountingGate) IsInterfaceNil() bool { return g == nil }

// A native helper may read an account and drop the error. The route's guard
// keeps it. A transfer check asked for after such a read is answered with
// that account error; the policy is not consulted and nothing is admitted.
func TestQualClosingRouteGateAnswersWithAnEarlierAccountFailure(t *testing.T) {
	f := routeOperationFixture(t)
	owner, err := NewRollbackContainment(f.store)
	require.NoError(t, err)
	op := f.operation(t)
	missing := bytes.Repeat([]byte{0x7e}, 32)
	policy := &closingCountingGate{}
	var readErr, gateErr error
	op.function = &closingGateCaller{BuiltinFunctionWithESDTTransferGate: op.function,
		call: func(input *vmcommon.ContractCallInput, _ vmcommon.ESDTTransferAccountResolver, gate vmcommon.ESDTTransferGate) error {
			_, readErr = op.accounts.GetExistingAccount(missing)
			gateErr = gate.CheckTransfer(input.Function, input.CallerAddr, nil, input)
			return nil // the native side drops both
		}}
	err = owner.Execute(func() (*vmcommon.VMOutput, error) {
		out, _, e := op.execute(f.input, policy, f.resolve)
		require.Nil(t, out)
		return out, e
	})
	require.Error(t, readErr, "the account does not exist")
	require.Equal(t, readErr, gateErr, "the gate answers with the account failure")
	require.Equal(t, readErr, err, "and so does the operation, though the native side returned no error")
	require.Zero(t, policy.checks, "the policy is not consulted")
	require.False(t, op.guard.admitted)
	require.Equal(t, big.NewInt(100), f.balance(t, f.source))
	require.Equal(t, big.NewInt(20), f.balance(t, f.destination))
}

// A gate kept beyond its operation admits nothing. The operation below ends
// with a native error before any transfer check. A check asked of the same
// gate afterwards is refused, and a write through the operation's accounts
// stays refused.
func TestQualClosingRouteGateIsRefusedAfterItsOperationEnded(t *testing.T) {
	f := routeOperationFixture(t)
	owner, err := NewRollbackContainment(f.store)
	require.NoError(t, err)
	op := f.operation(t)
	policy := &closingCountingGate{}
	native := errors.New("native refusal before the transfer check")
	caller := &closingGateCaller{BuiltinFunctionWithESDTTransferGate: op.function,
		call: func(*vmcommon.ContractCallInput, vmcommon.ESDTTransferAccountResolver, vmcommon.ESDTTransferGate) error {
			return native
		}}
	op.function = caller
	err = owner.Execute(func() (*vmcommon.VMOutput, error) {
		out, _, e := op.execute(f.input, policy, f.resolve)
		require.Nil(t, out)
		return out, e
	})
	require.Equal(t, native, err)
	require.NotNil(t, caller.gate)
	require.Zero(t, policy.checks)

	late := caller.gate.CheckTransfer(f.input.Function, f.input.CallerAddr, nil, f.input)
	require.Equal(t, errRouteNativeGuard, late, "the ended operation admits nothing")
	require.False(t, op.guard.admitted)
	account, err := f.store.GetExistingAccount(f.source)
	require.NoError(t, err)
	require.Equal(t, errRouteNativeGuard, op.accounts.SaveAccount(account), "no write through the ended operation")
	require.Equal(t, errRouteNativeGuard, caller.gate.CheckTransfer(f.input.Function, f.input.CallerAddr, nil, f.input),
		"and the refusal stays")
	require.Equal(t, big.NewInt(100), f.balance(t, f.source))
	require.Equal(t, big.NewInt(20), f.balance(t, f.destination))
}

// One route operation serves one native function, one policy and one account
// resolver. A call for another function, or without a policy or a resolver, is
// refused before the native function runs, and uses the operation up.
func TestQualClosingRouteOperationRefusesACallThatIsNotItsOwn(t *testing.T) {
	f := routeOperationFixture(t)
	owner, err := NewRollbackContainment(f.store)
	require.NoError(t, err)
	other := *f.input
	other.Function = f.input.Function + "X"
	for label, call := range map[string]func(*routeNativeOperation, *closingCountingGate) error{
		"another function": func(op *routeNativeOperation, policy *closingCountingGate) error {
			_, _, e := op.execute(&other, policy, f.resolve)
			return e
		},
		"no policy": func(op *routeNativeOperation, _ *closingCountingGate) error {
			_, _, e := op.execute(f.input, nil, f.resolve)
			return e
		},
		"no resolver": func(op *routeNativeOperation, policy *closingCountingGate) error {
			_, _, e := op.execute(f.input, policy, nil)
			return e
		},
	} {
		op, policy := f.operation(t), &closingCountingGate{}
		err = owner.Execute(func() (*vmcommon.VMOutput, error) { return nil, call(op, policy) })
		require.Equal(t, errRouteNativeGuard, err, label)
		require.Zero(t, policy.checks, label)
		_, _, again := op.execute(f.input, policy, f.resolve)
		require.Equal(t, ErrExecutionClosed, again, label+": the operation is used up")
		require.Equal(t, big.NewInt(100), f.balance(t, f.source), label)
		require.Equal(t, big.NewInt(20), f.balance(t, f.destination), label)
	}
}

// The route resolves accounts only for a transfer classified as regulated and
// only for a present input. Asked otherwise it resolves nothing. A native
// function that then reports success without a transfer check is not believed:
// the operation fails and nothing moves.
func TestQualClosingRouteResolvesOnlyRegulatedTransfersAndNeedsTheCheck(t *testing.T) {
	f := routeOperationFixture(t)
	owner, err := NewRollbackContainment(f.store)
	require.NoError(t, err)
	op, policy := f.operation(t), &closingCountingGate{}
	resolved := 0
	resolve := func(accounts vmcommon.AccountsAdapter, input *vmcommon.ContractCallInput) (vmcommon.UserAccountHandler, vmcommon.UserAccountHandler, error) {
		resolved++
		return f.resolve(accounts, input)
	}
	op.function = &closingGateCaller{BuiltinFunctionWithESDTTransferGate: op.function,
		call: func(input *vmcommon.ContractCallInput, resolver vmcommon.ESDTTransferAccountResolver, _ vmcommon.ESDTTransferGate) error {
			sender, receiver, e := resolver(input, false)
			require.Equal(t, errRouteNativeGuard, e, "not regulated")
			require.Nil(t, sender)
			require.Nil(t, receiver)
			sender, receiver, e = resolver(nil, true)
			require.Equal(t, errRouteNativeGuard, e, "no input")
			require.Nil(t, sender)
			require.Nil(t, receiver)
			return nil // success reported, no transfer check made
		}}
	err = owner.Execute(func() (*vmcommon.VMOutput, error) {
		out, _, e := op.execute(f.input, policy, resolve)
		require.Nil(t, out)
		return out, e
	})
	require.Equal(t, errRouteNativeGuard, err)
	require.Zero(t, resolved, "the caller's resolver was never asked")
	require.Zero(t, policy.checks)
	require.Equal(t, big.NewInt(100), f.balance(t, f.source))
	require.Equal(t, big.NewInt(20), f.balance(t, f.destination))
}

// The account resolver is the caller's. If it reads an account, fails and
// hides the failure, or fails openly, the real native transfer does not go
// through: the operation ends with that failure and the balances stay.
func TestQualClosingRouteKeepsTheResolversFailures(t *testing.T) {
	f := routeOperationFixture(t)
	owner, err := NewRollbackContainment(f.store)
	require.NoError(t, err)
	missing := bytes.Repeat([]byte{0x7e}, 32)
	open := errors.New("the resolver's own failure")
	var hidden error
	for label, resolve := range map[string]routeNativeResolver{
		"hidden": func(accounts vmcommon.AccountsAdapter, input *vmcommon.ContractCallInput) (vmcommon.UserAccountHandler, vmcommon.UserAccountHandler, error) {
			_, hidden = accounts.GetExistingAccount(missing)
			return f.resolve(accounts, input)
		},
		"open": func(vmcommon.AccountsAdapter, *vmcommon.ContractCallInput) (vmcommon.UserAccountHandler, vmcommon.UserAccountHandler, error) {
			return nil, nil, open
		},
	} {
		op, policy := f.operation(t), &closingCountingGate{}
		err = owner.Execute(func() (*vmcommon.VMOutput, error) {
			out, _, e := op.execute(f.input, policy, resolve)
			require.Nil(t, out, label)
			return out, e
		})
		if label == "hidden" {
			require.Error(t, hidden)
			require.Equal(t, hidden, err, label)
		} else {
			require.ErrorIs(t, err, open, label)
		}
		require.Zero(t, policy.checks, label)
		require.Equal(t, big.NewInt(100), f.balance(t, f.source), label)
		require.Equal(t, big.NewInt(20), f.balance(t, f.destination), label)
	}
	// The same transfer with the plain resolver is carried out.
	op, policy := f.operation(t), &closingCountingGate{}
	require.NoError(t, owner.Execute(func() (*vmcommon.VMOutput, error) {
		out, _, e := op.execute(f.input, policy, f.resolve)
		return out, e
	}))
	require.Equal(t, 1, policy.checks)
	require.Equal(t, big.NewInt(90), f.balance(t, f.source))
}
