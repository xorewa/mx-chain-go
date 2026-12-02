package drwa

import (
	"github.com/multiversx/mx-chain-core-go/core/check"
	nativeTx "github.com/multiversx/mx-chain-core-go/data/transaction"
	"github.com/multiversx/mx-chain-go/state"
	vmcommon "github.com/multiversx/mx-chain-vm-common-go"
)

// directHolderNativeStateOwner is the existing shard transaction processor,
// not an independent fee, guardian or nonce implementation.
type directHolderNativeStateOwner interface {
	CheckDRWADirectHolderPrelude(*state.AccountsDB, *nativeTx.Transaction, *vmcommon.ContractCallInput) error
	IsInterfaceNil() bool
}

// nativeDirectHolderPrelude supplies the native read-only portion of
// directHolderRouteHost. The enclosing current reader and original signature
// authenticator still own the header and original binding. The actual native
// payment/refund/fee accumulator and rollback owner are not installed here.
type nativeDirectHolderPrelude struct {
	store *state.AccountsDB
	owner directHolderNativeStateOwner
}

func (p *nativeDirectHolderPrelude) NativePrelude(tx *nativeTx.Transaction, input *vmcommon.ContractCallInput, header *HeaderTimeContext) error {
	if p == nil || p.store == nil || check.IfNil(p.owner) || header == nil {
		return errDirectHolderRoute
	}
	return p.owner.CheckDRWADirectHolderPrelude(p.store, tx, input)
}
