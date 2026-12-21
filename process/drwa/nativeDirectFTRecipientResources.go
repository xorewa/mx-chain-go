package drwa

import (
	"bytes"
	"math"

	"github.com/multiversx/mx-chain-core-go/core/check"
	"github.com/multiversx/mx-chain-core-go/data/smartContractResult"
	nativeValidation "github.com/multiversx/mx-chain-go/process/transaction"
	vmcommon "github.com/multiversx/mx-chain-vm-common-go"
)

// ArgsNativeDirectFTRecipientResources binds the existing source-proof,
// funding and result owners. Physical result limits are selected inputs;
// this constructor has no production or test fallback values.
type ArgsNativeDirectFTRecipientResources struct {
	Setup                    *SetupShard
	Funding                  *CarrierFunding
	Source                   nativeValidation.NativeValidationSource
	DataBytes, BaselineBytes int
}

// NativeDirectFTRecipientResources verifies one funded direct FT recipient
// continuation from the canonical source items. It does not publish a result,
// charge a fee or choose an active-schedule tariff. The V2 native reservation
// is independently reconciled by the caller before this allocation is used.
type NativeDirectFTRecipientResources struct {
	args ArgsNativeDirectFTRecipientResources
}

var _ nativeDirectFTRecipientResourceOwner = (*NativeDirectFTRecipientResources)(nil)

func NewNativeDirectFTRecipientResources(args ArgsNativeDirectFTRecipientResources) (*NativeDirectFTRecipientResources, error) {
	if args.Setup == nil || args.Setup.codec == nil || args.Setup.args.Effects == nil ||
		args.Setup.args.Effects.codec == nil || args.Setup.args.Effects.codec.state == nil ||
		args.Funding == nil || args.Funding.codec == nil || args.Funding.codec.state == nil ||
		args.Funding.codec.state.accounts != args.Setup.args.Accounts ||
		args.Setup.args.Effects.codec.state.accounts != args.Setup.args.Accounts ||
		check.IfNil(args.Source.Hasher) || check.IfNil(args.Source.VersionChecker) ||
		args.DataBytes <= 0 || args.BaselineBytes <= 0 || args.BaselineBytes > args.DataBytes {
		return nil, errValueEffectCompletion
	}
	return &NativeDirectFTRecipientResources{args: args}, nil
}

func (r *NativeDirectFTRecipientResources) IsInterfaceNil() bool { return r == nil }

// VerifyNativeDirectFTContinuation is the source's construction serviceability
// check. It uses the same installed setup, funding and validation source as
// the recipient result owner. The active schedule is never substituted for
// the reservation's pinned identity.
func (r *NativeDirectFTRecipientResources) VerifyNativeDirectFTContinuation(header *HeaderTimeContext,
	identity valueEffectIdentity, reservation CarrierReservation) error {
	if r == nil || r.args.Setup == nil || r.args.Setup.codec == nil ||
		r.args.Setup.codec.hasher == nil || r.args.Setup.source == nil ||
		r.args.Funding == nil || header == nil ||
		identity.class != directFTKind || len(identity.token) == 0 ||
		len(identity.effect) != r.args.Setup.codec.hasher.Size() || reservation.Legs != 1 ||
		reservation.Price.Source == 0 || reservation.Price.Destination == 0 ||
		reservation.Price.Success == 0 || reservation.Price.Refund == 0 || reservation.Price.Completion == 0 ||
		!bytes.Equal(reservation.Identity, r.args.Funding.priceIdentity(directFTKind, reservation.Price)) {
		return errValueEffectCompletion
	}
	current, err := r.args.Setup.source.EvaluatedHeaderTimeContext()
	if err != nil || current != header || r.args.Source.CheckCompleteForLeaseAuthentication() != nil {
		return errValueEffectCompletion
	}
	return nil
}

func (r *NativeDirectFTRecipientResources) VerifyRecipientSettlementAllocation(header *HeaderTimeContext,
	effect *recipientSourceEffectBinding) (nativeDirectFTRecipientAllocation, error) {
	var none nativeDirectFTRecipientAllocation
	if r == nil || header == nil || effect == nil || effect.item == nil || effect.funding == nil ||
		effect.record == nil || effect.item.membership == nil {
		return none, errValueEffectCompletion
	}
	m := effect.item.membership
	shard, _, _, _, err := header.ExecutionCoordinates()
	if err != nil || shard != m.consumer || m.producer == m.consumer ||
		!m.bindsSourceEffect(effect, effect.identity.token, effect.destination, r.args.Source,
			r.args.Setup.codec, r.args.Setup.args.Effects, r.args.Funding) {
		return none, errValueEffectCompletion
	}
	binding, err := r.args.Funding.binding(directFTKind, effect.identity.effect)
	if err != nil || !bytes.Equal(binding, effect.fundingContext.binding) {
		return none, errValueEffectCompletion
	}
	state, err := r.args.Funding.decode(directFTKind, binding, effect.funding.record)
	if err != nil || state == nil || state.Phase != CarrierOpen || state.Legs != 1 ||
		!bytes.Equal(state.Identity, effect.fundingContext.priceIdentity) ||
		state.Price.Destination == 0 || state.Price.Success == 0 || state.Price.Refund == 0 || state.Price.Completion == 0 {
		return none, errValueEffectCompletion
	}
	leg, err := carrierLegGas(state.Price)
	if err != nil || state.Price.Success > math.MaxUint64-state.Price.Completion {
		return none, keepNodeLocalFault(err, ErrCarrierUnderfunded)
	}
	result := state.Price.Success + state.Price.Completion
	if result > leg || state.Price.Destination > leg-result {
		return none, ErrCarrierUnderfunded
	}
	return nativeDirectFTRecipientAllocation{carrierGas: leg, destinationGas: state.Price.Destination,
		resultGas: result, limits: directFTTerminalLimits{dataBytes: r.args.DataBytes, baselineBytes: r.args.BaselineBytes}}, nil
}

// VerifyRecipientRefundAllocation selects the mutually exclusive full-return
// result partition from the same authenticated source effect and pinned
// funding record. It does not authorize failure classification, construct a
// native return, publish an SCR or consume an effect.
func (r *NativeDirectFTRecipientResources) VerifyRecipientRefundAllocation(header *HeaderTimeContext,
	effect *recipientSourceEffectBinding) (nativeDirectFTRecipientAllocation, error) {
	allocation, err := r.VerifyRecipientSettlementAllocation(header, effect)
	if err != nil {
		return nativeDirectFTRecipientAllocation{}, err
	}
	if effect == nil || effect.record == nil {
		return nativeDirectFTRecipientAllocation{}, errValueEffectCompletion
	}
	price := effect.record
	if price.refundGas == 0 || price.completionGas == 0 ||
		price.refundGas > math.MaxUint64-price.completionGas ||
		allocation.destinationGas > allocation.carrierGas {
		return nativeDirectFTRecipientAllocation{}, ErrCarrierUnderfunded
	}
	resultGas := price.refundGas + price.completionGas
	if resultGas > allocation.carrierGas-allocation.destinationGas {
		return nativeDirectFTRecipientAllocation{}, ErrCarrierUnderfunded
	}
	allocation.resultGas = resultGas
	return allocation, nil
}

func (r *NativeDirectFTRecipientResources) VerifyRecipientSettlementResult(header *HeaderTimeContext,
	effect *recipientSourceEffectBinding, allocation nativeDirectFTRecipientAllocation,
	output *vmcommon.VMOutput, result *smartContractResult.SmartContractResult) error {
	actual, err := r.VerifyRecipientSettlementAllocation(header, effect)
	if err != nil || actual != allocation || output == nil || result == nil ||
		output.ReturnCode != vmcommon.Ok || output.GasRemaining != 0 ||
		(output.GasRefund != nil && output.GasRefund.Sign() != 0) ||
		len(output.OutputAccounts) != 0 || len(output.DeletedAccounts) != 0 ||
		result.GasLimit != actual.resultGas {
		return errValueEffectCompletion
	}
	m := effect.item.membership
	shard, epoch, nonce, round, err := header.ExecutionCoordinates()
	if err != nil {
		return errValueEffectCompletion
	}
	executed := SourceReceiptCoordinates{Shard: shard, Epoch: epoch, Nonce: nonce, Round: round}
	terminal, err := decodeDirectFTTerminal(r.args.Setup.codec, result.Data, actual.limits)
	if err != nil || terminal.kind != directFTSettlementResult || terminal.destination != executed ||
		!boundDirectFTTerminalOriginal(terminal, effect.record, m.original, m.originalHash, result,
			executed) {
		return errValueEffectCompletion
	}
	return nil
}

// VerifyRecipientRefundResult binds the single full-return carrier to the
// authenticated source effect and the mutually exclusive refund allocation.
// The native failure owner still supplies the rolled-back VM output and its
// own baseline return; this verifier neither creates nor publishes either.
func (r *NativeDirectFTRecipientResources) VerifyRecipientRefundResult(header *HeaderTimeContext,
	effect *recipientSourceEffectBinding, allocation nativeDirectFTRecipientAllocation,
	output *vmcommon.VMOutput, result *smartContractResult.SmartContractResult) error {
	actual, err := r.VerifyRecipientRefundAllocation(header, effect)
	if err != nil || actual != allocation || output == nil || result == nil ||
		output.ReturnCode == vmcommon.Ok || output.GasRemaining != 0 ||
		(output.GasRefund != nil && output.GasRefund.Sign() != 0) ||
		len(output.OutputAccounts) != 0 || len(output.DeletedAccounts) != 0 ||
		result.GasLimit != actual.resultGas {
		return errValueEffectCompletion
	}
	m := effect.item.membership
	shard, epoch, nonce, round, err := header.ExecutionCoordinates()
	if err != nil {
		return errValueEffectCompletion
	}
	executed := SourceReceiptCoordinates{Shard: shard, Epoch: epoch, Nonce: nonce, Round: round}
	terminal, err := decodeDirectFTTerminal(r.args.Setup.codec, result.Data, actual.limits)
	if err != nil || terminal.kind != directFTRefundResult || terminal.destination != executed ||
		!boundDirectFTTerminalOriginal(terminal, effect.record, m.original, m.originalHash, result,
			executed) {
		return errValueEffectCompletion
	}
	return nil
}
