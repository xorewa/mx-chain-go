package drwa

import (
	"bytes"

	"github.com/multiversx/mx-chain-core-go/core/check"
	"github.com/multiversx/mx-chain-core-go/data/smartContractResult"
	"github.com/multiversx/mx-chain-go/vm"
	vmcommon "github.com/multiversx/mx-chain-vm-common-go"
)

// The actual native carrier owner must independently verify the complete
// existing allocation and selected physical limits. Neither retained price
// nor the original transaction gas limit proves resource availability.
// These are operation-local observations, not a new wire/storage scheme.
type nativeDirectFTRecipientAllocation struct {
	carrierGas, destinationGas, resultGas uint64
	limits                                directFTTerminalLimits
}

type nativeDirectFTRecipientResourceOwner interface {
	VerifyRecipientSettlementAllocation(*HeaderTimeContext, *recipientSourceEffectBinding) (nativeDirectFTRecipientAllocation, error)
	VerifyRecipientSettlementResult(*HeaderTimeContext, *recipientSourceEffectBinding, nativeDirectFTRecipientAllocation,
		*vmcommon.VMOutput, *smartContractResult.SmartContractResult) error
	VerifyRecipientRefundAllocation(*HeaderTimeContext, *recipientSourceEffectBinding) (nativeDirectFTRecipientAllocation, error)
	VerifyRecipientRefundResult(*HeaderTimeContext, *recipientSourceEffectBinding, nativeDirectFTRecipientAllocation,
		*vmcommon.VMOutput, *smartContractResult.SmartContractResult) error
	IsInterfaceNil() bool
}

// executeNativeDirectFTRecipientSettlement joins the real native recipient
// credit and position owner to the sole actual V2 result constructor inside
// the same original rollback. No caller provides a result, source proof or
// invented return disposition. The original native result owner constructs
// the SCR only after a real successful native VMOutput, and owns eventual
// publication/fees. The distinct authentic denial/return path may not call
// this success method on an error. It remains closed until its genuine owner
// and funded continuation are available.
func (o *NativeDirectHolderOwner) executeNativeDirectFTRecipientSettlement(op *rollbackOperation, reader *setupLocalStateReader,
	selected nativeValueOriginal, effect *recipientSourceEffectBinding, input *vmcommon.ContractCallInput,
	binding positionTransferBinding, policy vmcommon.ESDTTransferGate, resources nativeDirectFTRecipientResourceOwner, reserved uint64,
	resultOwner func(*vmcommon.VMOutput, uint64) (*smartContractResult.SmartContractResult, error)) (
	*vmcommon.VMOutput, *smartContractResult.SmartContractResult, uint64, error) {
	if o == nil || o.args.Setup == nil || op == nil || reader == nil || reader.current == nil ||
		reader.current.boundary != op.owner || reader.setup != o.args.Setup || effect == nil || effect.record == nil ||
		effect.record.roles.Guarded || effect.record.roles.Relayed || selected.header == nil || input == nil ||
		check.IfNil(policy) || check.IfNil(resources) || reserved == 0 || resultOwner == nil {
		return nil, nil, 0, vm.DRWAConfigFault("executeNativeDirectFTRecipientSettlement")
	}
	r := effect.record
	price := CarrierPrice{Destination: r.destinationGas, Success: r.successGas, Refund: r.refundGas, Completion: r.completionGas}
	if !selected.header.WasBound() {
		return nil, nil, 0, vm.DRWAConfigFault("unbound native recipient header", ErrInactiveHeaderTime)
	}
	shard, epoch, nonce, round, err := selected.header.ExecutionCoordinates()
	if err != nil {
		return nil, nil, 0, vm.DRWAKeepClass(err, err)
	}
	if shard == r.origin.Shard {
		return nil, nil, 0, vm.DRWAConfigFault("invariant: executeNativeDirectFTRecipientSettlement")
	}
	coords := SourceReceiptCoordinates{Shard: shard, Epoch: epoch, Nonce: nonce, Round: round}
	boundary := reader.current.boundary
	accounts := o.args.Setup.args.Accounts
	var allocation nativeDirectFTRecipientAllocation
	err = op.withWrite(boundary, accounts, func() error {
		return verifyReadOnlyNativeState(boundary.stores, func() error {
			var e error
			allocation, e = resources.VerifyRecipientSettlementAllocation(selected.header, effect)
			if e != nil {
				return e
			}
			if allocation.destinationGas == 0 || allocation.destinationGas != price.Destination || allocation.carrierGas > reserved ||
				allocation.limits.dataBytes <= 0 || allocation.limits.baselineBytes <= 0 ||
				allocation.limits.baselineBytes > allocation.limits.dataBytes {
				return ErrCarrierUnderfunded
			}
			_, e = valueDestinationGas(price, allocation.carrierGas, 0)
			return e
		}, errValueEffectCompletion)
	})
	if err != nil {
		return nil, nil, 0, err
	}
	destinationInput := cloneDirectInput(input)
	destinationInput.GasProvided = allocation.destinationGas
	output, err := o.executeNativeDirectFTRecipientCredit(op, reader, selected, effect, destinationInput, binding, policy)
	if err != nil {
		return output, nil, 0, err
	}
	if !plainFTNativeOutput(output, allocation.destinationGas) || output.GasRemaining != 0 {
		return nil, nil, 0, vm.DRWAConfigFault("invariant: executeNativeDirectFTRecipientSettlement")
	}
	remaining, err := valueDestinationGas(price, allocation.carrierGas, allocation.destinationGas-output.GasRemaining)
	if err != nil || allocation.resultGas > remaining {
		return nil, nil, 0, keepNodeLocalFault(err, ErrCarrierUnderfunded)
	}
	observedGas := output.GasRemaining
	var result *smartContractResult.SmartContractResult
	err = op.withWrite(boundary, accounts, func() error {
		return verifyReadOnlyNativeState(boundary.stores, func() error {
			baseline, e := resultOwner(output, allocation.resultGas)
			if e != nil {
				return e
			}
			if baseline == nil || baseline.GasLimit != allocation.resultGas {
				return errValueEffectCompletion
			}
			data, e := bindDirectFTTerminalResult(o.args.Setup.codec, effect, directFTSettlementResult, coords, baseline, allocation.limits)
			if e != nil {
				return e
			}
			// Only the reserved Data changes on the sole actual native result.
			// Detach the result using the original native marshaller before
			// verification and returning it to its existing V2 owner.
			raw, e := o.args.Source.ProtoMarshalizer.Marshal(baseline)
			if e != nil {
				return e
			}
			result = &smartContractResult.SmartContractResult{}
			if e = o.args.Source.ProtoMarshalizer.Unmarshal(result, raw); e != nil {
				return e
			}
			result.Data = bytes.Clone(data)
			frozenResult, e := o.args.Source.ProtoMarshalizer.Marshal(result)
			if e != nil {
				return e
			}
			if e = resources.VerifyRecipientSettlementResult(selected.header, effect, allocation, output, result); e != nil {
				return e
			}
			after, e := o.args.Source.ProtoMarshalizer.Marshal(result)
			if e != nil {
				return e
			}
			if !bytes.Equal(frozenResult, after) || !plainFTNativeOutput(output, allocation.destinationGas) ||
				output.GasRemaining != observedGas {
				return errValueEffectCompletion
			}
			return nil
		}, errValueEffectCompletion)
	})
	if err != nil {
		return nil, nil, 0, err
	}
	if result == nil {
		return nil, nil, 0, errValueEffectCompletion
	}
	// The existing native V2 owner needs this exact already-verified local
	// execution allocation, not the full original GasLimit or a second
	// resource lookup. It alone owns actual fee/accounting publication.
	return output, result, allocation.destinationGas, nil
}
