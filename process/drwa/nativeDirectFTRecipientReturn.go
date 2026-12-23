package drwa

import (
	"bytes"

	"github.com/multiversx/mx-chain-core-go/core/check"
	"github.com/multiversx/mx-chain-core-go/data/smartContractResult"
	nativeTx "github.com/multiversx/mx-chain-core-go/data/transaction"
	"github.com/multiversx/mx-chain-go/state"
	"github.com/multiversx/mx-chain-go/vm"
	vmcommon "github.com/multiversx/mx-chain-vm-common-go"
)

// ExecuteDestinationReturn is the post-rollback original destination return
// boundary. The failure token is minted only by ExecuteDestinationSettlement
// after its owned native journal reverted. The original and source effect are
// independently reauthenticated before V2 constructs its one baseline return.
// V2 alone publishes and accounts for the detached wrapped result; a caller
// cannot substitute a result or turn an infrastructure error into a denial.
func (o *NativeDirectHolderOwner) ExecuteDestinationReturn(tx *nativeTx.Transaction, originalHash []byte,
	input *vmcommon.ContractCallInput, reserved uint64, observed error,
	baseline func(*vmcommon.VMOutput, uint64) (*smartContractResult.SmartContractResult, error),
	publish func(*vmcommon.VMOutput, *smartContractResult.SmartContractResult, uint64, uint32) error) error {
	failure, ok := observed.(*NativeDirectFTDestinationFailure)
	if !ok || o == nil || o.args.Setup == nil || o.args.Holder == nil || tx == nil || input == nil ||
		failure == nil || failure.used.Load() || failure.cause == nil || failure.output == nil ||
		failure.output.ReturnCode == vmcommon.Ok || !bytes.Equal(failure.originalHash, originalHash) ||
		reserved == 0 || baseline == nil || publish == nil || check.IfNil(o.args.RecipientResources) {
		return vm.DRWAConfigFault("invariant: ExecuteDestinationReturn")
	}
	if !failure.used.CompareAndSwap(false, true) {
		return vm.DRWAContextChanged(nil)
	}
	accounts := o.args.Setup.args.Accounts
	boundary := &RollbackContainment{stores: []state.AccountsAdapter{accounts}, nativeOwned: true}
	err := boundary.executeOwned(func(op *rollbackOperation) ([]*vmcommon.VMOutput, error) {
		var selected nativeValueOriginal
		var effect *recipientSourceEffectBinding
		e := op.withWrite(boundary, accounts, func() error {
			return verifyReadOnlyNativeState(boundary.stores, func() error {
				var err error
				selected, effect, err = o.authenticateDestinationOriginal(tx, originalHash, input)
				return err
			}, errDirectHolderRoute)
		})
		if e != nil {
			return nil, vm.DRWAKeepClass(e, e)
		}
		if effect == nil || effect.record == nil || effect.roles.Guarded || effect.roles.Relayed {
			return nil, vm.DRWAContextChanged(nil)
		}
		var allocation nativeDirectFTRecipientAllocation
		e = op.withWrite(boundary, accounts, func() error {
			return verifyReadOnlyNativeState(boundary.stores, func() error {
				var err error
				allocation, err = o.args.RecipientResources.VerifyRecipientRefundAllocation(selected.header, effect)
				if err != nil {
					return vm.DRWAKeepClass(err, err)
				}
				if allocation.carrierGas > reserved || allocation.resultGas == 0 {
					return ErrCarrierUnderfunded
				}
				return nil
			}, errValueEffectCompletion)
		})
		if e != nil {
			return nil, e
		}
		var native *smartContractResult.SmartContractResult
		e = op.withWrite(boundary, accounts, func() error {
			return verifyReadOnlyNativeState(boundary.stores, func() error {
				var err error
				native, err = baseline(failure.output, allocation.resultGas)
				return err
			}, errValueEffectCompletion)
		})
		if e != nil {
			return nil, e
		}
		result, destinationGas, e := o.bindNativeDirectFTRecipientRefund(selected, effect, failure.output,
			native, reserved)
		if e != nil {
			return nil, e
		}
		// Publication is the final action. There are no DRWA state writes or
		// ordinary error-processing fallbacks after V2 accepts the one result.
		e = op.withWrite(boundary, accounts, func() error {
			return publish(failure.output, result, destinationGas, effect.record.origin.Epoch)
		})
		if e != nil {
			return nil, e
		}
		return []*vmcommon.VMOutput{failure.output}, nil
	})
	if err != nil {
		return err
	}
	return nil
}
