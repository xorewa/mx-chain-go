package drwa

import (
	"bytes"

	"github.com/multiversx/mx-chain-core-go/core"
	"github.com/multiversx/mx-chain-core-go/core/check"
	vmcommon "github.com/multiversx/mx-chain-vm-common-go"
)

// resolveExistingDirectHolderAccounts is the native account loader for the
// selected direct route. Use only the guarded adapter of the single native
// operation; never create a missing holder account. Native account
// resolution precedes factor admission, so the guard permits reads only
// until its existing CheckTransfer path admits the operation.
// The outer route binds both addresses to the execution shard and to the
// verified original. The ordinary hook retains its existing loader.
func resolveExistingDirectHolderAccounts(accounts vmcommon.AccountsAdapter, input *vmcommon.ContractCallInput) (vmcommon.UserAccountHandler, vmcommon.UserAccountHandler, error) {
	guarded, ok := accounts.(*routeNativeAccounts)
	if !ok || guarded == nil || guarded.guard == nil || guarded.guard.closed || input == nil ||
		input.Function != core.BuiltInFunctionESDTTransfer {
		return nil, nil, errRouteNativeGuard
	}
	sender, err := resolveDirectHolderAccount(guarded, input.CallerAddr)
	if err != nil {
		return nil, nil, err
	}
	if bytes.Equal(input.CallerAddr, input.RecipientAddr) {
		return sender, sender, nil
	}
	recipient, err := resolveDirectHolderAccount(guarded, input.RecipientAddr)
	if err != nil {
		return nil, nil, err
	}
	return sender, recipient, nil
}

// resolveOriginalNativeValueAccounts is the existing self-call account
// resolution form of the native multi transfer. Its inner guarded primitive
// owns all later account reads and saves; never manufacture a holder.
func resolveOriginalNativeValueAccounts(accounts vmcommon.AccountsAdapter, input *vmcommon.ContractCallInput) (vmcommon.UserAccountHandler, vmcommon.UserAccountHandler, error) {
	guarded, ok := accounts.(*routeNativeAccounts)
	if !ok || guarded == nil || guarded.guard == nil || guarded.guard.closed || input == nil ||
		input.Function != core.BuiltInFunctionMultiESDTNFTTransfer || !bytes.Equal(input.CallerAddr, input.RecipientAddr) {
		return nil, nil, errRouteNativeGuard
	}
	sender, err := resolveDirectHolderAccount(guarded, input.CallerAddr)
	if err != nil {
		return nil, nil, err
	}
	return sender, sender, nil
}

func resolveDirectHolderAccount(accounts *routeNativeAccounts, address []byte) (vmcommon.UserAccountHandler, error) {
	if len(address) != len(core.SystemAccountAddress) || core.IsSmartContractAddress(address) || core.IsSystemAccountAddress(address) {
		return nil, errRouteNativeGuard
	}
	account, err := accounts.GetExistingAccount(address)
	if err != nil {
		return nil, err
	}
	user, ok := account.(vmcommon.UserAccountHandler)
	if !ok || check.IfNil(user) || !bytes.Equal(user.AddressBytes(), address) || len(user.GetCodeHash()) != 0 {
		return nil, errRouteNativeGuard
	}
	return user, nil
}
