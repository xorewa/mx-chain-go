package drwa

import (
	"bytes"

	"github.com/multiversx/mx-chain-core-go/core"
	"github.com/multiversx/mx-chain-core-go/core/check"
	"github.com/multiversx/mx-chain-go/vm"
	vmcommon "github.com/multiversx/mx-chain-vm-common-go"
)

// completeNativeDirectFTSourceEffect composes the existing native retained
// CarrierFunding/accumulator completion owner with the actual original source
// receipt. Its host must be the sole native canonical result and source
// application owner: Verify binds the exact original, accepted source item
// and destination result membership; Apply consumes only a successful native
// source result/full return within this same rollback. None of those
// dependencies is produced here. The gated-direct success and refund-credit
// hosts are selected by the authenticated terminal caller.
//
// This method never re-gates a truthful original-holder reversal by current
// positive eligibility and never computes fees from retained pricing.
func (o *NativeDirectHolderOwner) completeNativeDirectFTSourceEffect(operation *rollbackOperation,
	header *HeaderTimeContext, membership *recipientNativeDirectFTTerminal,
	physical directFTRecordLimits, originalBytes int, limits directFTTerminalLimits, host valueCompletionHost, provided uint64) (*vmcommon.VMOutput, error) {
	if o == nil || o.args.Setup == nil || o.args.ValueFunding == nil || operation == nil ||
		operation.owner == nil || header == nil || membership == nil ||
		membership.owner == nil || membership.member == nil || membership.result == nil ||
		o.args.Holder == nil || check.IfNil(host) {
		return nil, vm.DRWAConfigFault("completeNativeDirectFTSourceEffect")
	}
	setup := o.args.Setup
	finality := o.args.Holder.inputs().finality
	if finality == nil || membership.owner != finality {
		return nil, errValueEffectCompletion
	}
	result, resultHash, executedDestination := membership.result, membership.member.memberHash, membership.destination
	boundary := operation.owner
	codec := setup.codec
	if codec == nil || codec.state == nil || codec.state.accounts != setup.args.Accounts ||
		o.args.ValueFunding.codec == nil || o.args.ValueFunding.codec.state == nil || o.args.ValueFunding.codec.state.accounts != setup.args.Accounts ||
		setup.args.Effects == nil || setup.args.Effects.codec == nil || setup.args.Effects.codec.state == nil ||
		setup.args.Effects.codec.state.accounts != setup.args.Accounts {
		return nil, errValueEffectCompletion
	}
	shard, epoch, nonce, round, err := header.ExecutionCoordinates()
	if err != nil || shard != setup.args.Coordinator.SelfId() {
		return nil, errValueEffectCompletion
	}
	updated := SourceReceiptCoordinates{Shard: shard, Epoch: epoch, Nonce: nonce, Round: round}
	if err = finality.currentNativeDirectFTTerminal(membership, updated); err != nil {
		return nil, err
	}
	// The native canonical result selects the original identifier. Source
	// record and original bytes are read from their one actual local store;
	// neither is an input supplied by the result owner or caller.
	source, original, err := o.readNativeDirectFTCompletionOriginal(operation, membership, physical, originalBytes)
	if err != nil {
		return nil, err
	}
	if shard != source.origin.Shard || !updated.atOrAfter(source.origin) ||
		setup.args.Coordinator.ComputeId(source.roles.Sender) != shard ||
		setup.args.Coordinator.ComputeId(source.destination) != executedDestination.Shard {
		return nil, errValueEffectCompletion
	}
	raw, err := o.args.Source.ProtoMarshalizer.Marshal(result)
	if err != nil || !bytes.Equal(raw, membership.member.memberRaw) ||
		!bytes.Equal(o.args.Source.Hasher.Compute(string(raw)), resultHash) {
		return nil, errValueEffectCompletion
	}
	originalHash, err := core.CalculateHash(o.args.Source.ProtoMarshalizer, o.args.Source.Hasher, original)
	if err != nil {
		return nil, err
	}
	terminal, err := decodeDirectFTTerminal(codec, result.Data, limits)
	if err != nil || !boundDirectFTTerminalOriginal(terminal, source, original, originalHash, result, executedDestination) {
		return nil, errValueEffectCompletion
	}
	outcome := SourceReceiptSettled
	if terminal.kind == directFTRefundResult {
		outcome = SourceReceiptReturned
	}
	receipts, err := newSourceReceiptRecords(codec, o.args.ValueFunding.args.Limits, boundary)
	if err != nil {
		return nil, err
	}
	var previous *SourceReceipt
	err = operation.withWrite(boundary, setup.args.Accounts, func() error {
		var e error
		previous, e = receipts.readLocal(originalHash)
		if e != nil {
			return e
		}
		if previous == nil || previous.Source != source.origin || !bytes.Equal(previous.Payer, source.roles.FeePayer) ||
			(previous.Outcome != SourceReceiptPending && previous.Outcome != outcome) {
			return ErrSourceReceiptInvalid
		}
		if previous.Completed {
			retained, e := o.args.ValueFunding.Read(source.identity.class, source.identity.effect)
			if e != nil {
				return e
			}
			if retained == nil || retained.Phase != CarrierTerminal {
				return ErrSourceReceiptInvalid
			}
		}
		return nil
	})
	if err != nil {
		return nil, err
	}
	completion, err := newValueEffectCompletion(boundary, o.args.ValueFunding, setup.args.Effects, host)
	if err != nil {
		return nil, err
	}
	// The existing owner verifies canonical evidence even on duplicate
	// delivery, checks exact typed live effect/member/funding, applies the
	// actual native result/return and closes member/funding atomically.
	output, err := completion.complete(operation, detachNativeValueEffect(source.identity), raw, provided)
	if err != nil {
		return nil, err
	}
	var next SourceReceipt
	err = operation.withWrite(boundary, setup.args.Accounts, func() error {
		actual, e := receipts.readLocal(originalHash)
		if e != nil {
			return e
		}
		if actual == nil || actual.Source != previous.Source || !bytes.Equal(actual.Payer, previous.Payer) ||
			!sourceReceiptNext(*previous, *actual) {
			return ErrSourceReceiptInvalid
		}
		if output == nil {
			// Only an independently verified completed duplicate can reach
			// this branch; it cannot repeat receipt/accounting writes.
			if !actual.Completed || actual.Outcome != outcome {
				return ErrSourceReceiptInvalid
			}
			return nil
		}
		if output.ReturnCode != vmcommon.Ok || actual.Completed ||
			(actual.Outcome != SourceReceiptPending && actual.Outcome != outcome) || !updated.atOrAfter(actual.Updated) {
			return ErrSourceReceiptInvalid
		}
		// Gas finality/refund/beneficiary are independent actual native
		// accounting observations, preserved byte-for-byte. An outcome
		// does not assert either gas observation or its economic value.
		next = *actual
		next.Outcome, next.Completed, next.Updated = outcome, true, updated
		return nil
	})
	if err != nil {
		return nil, err
	}
	if output == nil {
		return nil, nil
	}
	if err = receipts.write(operation, next); err != nil {
		return nil, err
	}
	return output, nil
}
