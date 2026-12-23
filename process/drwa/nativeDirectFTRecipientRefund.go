package drwa

import (
	"bytes"

	"github.com/multiversx/mx-chain-core-go/core/check"
	"github.com/multiversx/mx-chain-core-go/data/smartContractResult"
	"github.com/multiversx/mx-chain-go/state"
	"github.com/multiversx/mx-chain-go/vm"
	vmcommon "github.com/multiversx/mx-chain-vm-common-go"
)

// bindNativeDirectFTRecipientRefund binds the one baseline native return to
// the authenticated effect and its pinned refund allocation. Its caller owns
// the original destination rollback and supplies the actual V2 error-return
// SCR after that rollback. This read-only step neither creates a second
// return nor publishes/charges one; V2 must verify the untouched baseline
// fields and publish the sole detached result as its final action.
func (o *NativeDirectHolderOwner) bindNativeDirectFTRecipientRefund(selected nativeValueOriginal,
	effect *recipientSourceEffectBinding, output *vmcommon.VMOutput,
	baseline *smartContractResult.SmartContractResult, reserved uint64) (
	*smartContractResult.SmartContractResult, uint64, error) {
	if o == nil || o.args.Setup == nil || o.args.Setup.codec == nil || selected.header == nil ||
		effect == nil || effect.record == nil || effect.item == nil || effect.item.membership == nil ||
		check.IfNil(o.args.RecipientResources) || output == nil || output.ReturnCode == vmcommon.Ok ||
		baseline == nil || reserved == 0 || len(output.OutputAccounts) != 0 || len(output.DeletedAccounts) != 0 ||
		(output.GasRefund != nil && output.GasRefund.Sign() != 0) {
		return nil, 0, vm.DRWAConfigFault("bindNativeDirectFTRecipientRefund")
	}
	r := effect.record
	shard, epoch, nonce, round, err := selected.header.ExecutionCoordinates()
	if err != nil {
		return nil, 0, vm.DRWAKeepClass(err, err)
	}
	if shard == r.origin.Shard {
		return nil, 0, vm.DRWAConfigFault("invariant: bindNativeDirectFTRecipientRefund")
	}
	price := CarrierPrice{Destination: r.destinationGas, Success: r.successGas,
		Refund: r.refundGas, Completion: r.completionGas}
	var allocation nativeDirectFTRecipientAllocation
	err = verifyReadOnlyNativeState([]state.AccountsAdapter{o.args.Setup.args.Accounts}, func() error {
		var e error
		allocation, e = o.args.RecipientResources.VerifyRecipientRefundAllocation(selected.header, effect)
		if e != nil {
			return e
		}
		if allocation.destinationGas == 0 || allocation.destinationGas != r.destinationGas ||
			allocation.carrierGas > reserved || output.GasRemaining != 0 ||
			allocation.limits.dataBytes <= 0 || allocation.limits.baselineBytes <= 0 ||
			allocation.limits.baselineBytes > allocation.limits.dataBytes || baseline.GasLimit != allocation.resultGas {
			return ErrCarrierUnderfunded
		}
		remaining, e := valueDestinationGas(price, allocation.carrierGas,
			allocation.destinationGas-output.GasRemaining)
		if e != nil || allocation.resultGas > remaining {
			return keepNodeLocalFault(e, ErrCarrierUnderfunded)
		}
		return nil
	}, errValueEffectCompletion)
	if err != nil {
		return nil, 0, err
	}
	coords := SourceReceiptCoordinates{Shard: shard, Epoch: epoch, Nonce: nonce, Round: round}
	data, err := bindDirectFTTerminalResult(o.args.Setup.codec, effect, directFTRefundResult, coords,
		baseline, allocation.limits)
	if err != nil {
		return nil, 0, err
	}
	raw, err := o.args.Source.ProtoMarshalizer.Marshal(baseline)
	if err != nil {
		return nil, 0, err
	}
	result := &smartContractResult.SmartContractResult{}
	if err = o.args.Source.ProtoMarshalizer.Unmarshal(result, raw); err != nil {
		return nil, 0, err
	}
	result.Data = bytes.Clone(data)
	frozen, err := o.args.Source.ProtoMarshalizer.Marshal(result)
	if err != nil {
		return nil, 0, err
	}
	err = verifyReadOnlyNativeState([]state.AccountsAdapter{o.args.Setup.args.Accounts}, func() error {
		return o.args.RecipientResources.VerifyRecipientRefundResult(selected.header, effect, allocation, output, result)
	}, errValueEffectCompletion)
	if err != nil {
		return nil, 0, err
	}
	after, err := o.args.Source.ProtoMarshalizer.Marshal(result)
	if err != nil {
		return nil, 0, vm.DRWAKeepClass(err, err)
	}
	if !bytes.Equal(frozen, after) {
		return nil, 0, errValueEffectCompletion
	}
	return result, allocation.destinationGas, nil
}
