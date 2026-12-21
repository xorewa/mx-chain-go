package drwa

import (
	"bytes"

	"github.com/multiversx/mx-chain-core-go/core"
	nativeTx "github.com/multiversx/mx-chain-core-go/data/transaction"
	vmcommon "github.com/multiversx/mx-chain-vm-common-go"
)

type nativeDirectFTRefundCompletionHost struct {
	owner      *NativeDirectHolderOwner
	operation  *rollbackOperation
	header     *HeaderTimeContext
	membership *recipientNativeDirectFTTerminal
	source     *directFTSourceRecord
	original   *nativeTx.Transaction
	limits     directFTTerminalLimits
	receipts   *sourceReceiptRecords
	applied    bool
}

var _ valueCompletionHost = (*nativeDirectFTRefundCompletionHost)(nil)

func (h *nativeDirectFTRefundCompletionHost) IsInterfaceNil() bool { return h == nil }

func (h *nativeDirectFTRefundCompletionHost) Verify(identity valueEffectIdentity, evidence []byte) error {
	if h == nil || h.owner == nil || h.operation == nil || h.header == nil || h.membership == nil ||
		h.membership.member == nil || h.membership.result == nil || h.source == nil || h.original == nil ||
		h.receipts == nil || !sameNativeValueEffect(identity, h.source.identity) ||
		!bytes.Equal(evidence, h.membership.member.memberRaw) {
		return errValueEffectCompletion
	}
	shard, epoch, nonce, round, err := h.header.ExecutionCoordinates()
	if err != nil || shard != h.source.origin.Shard || shard != h.owner.args.Setup.args.Coordinator.SelfId() ||
		h.membership.destination.Shard == shard {
		return errValueEffectCompletion
	}
	current := SourceReceiptCoordinates{Shard: shard, Epoch: epoch, Nonce: nonce, Round: round}
	if err = h.membership.owner.currentNativeDirectFTTerminal(h.membership, current); err != nil {
		return err
	}
	result := h.membership.result
	if h.source.refundGas > ^uint64(0)-h.source.completionGas ||
		result.GasLimit != h.source.refundGas+h.source.completionGas {
		return errValueEffectCompletion
	}
	actual, err := h.owner.args.Source.ProtoMarshalizer.Marshal(result)
	if err != nil || !bytes.Equal(actual, evidence) ||
		!bytes.Equal(h.owner.args.Source.Hasher.Compute(string(evidence)), h.membership.member.memberHash) {
		return errValueEffectCompletion
	}
	terminal, err := decodeDirectFTTerminal(h.owner.args.Setup.codec, result.Data, h.limits)
	if err != nil || terminal.kind != directFTRefundResult ||
		!boundDirectFTTerminalOriginal(terminal, h.source, h.original, h.source.roles.OriginalHash,
			result, h.membership.destination) {
		return errValueEffectCompletion
	}
	name, args, err := h.owner.args.Source.ArgsParser.ParseCallData(string(terminal.baseline))
	if err != nil || name != core.BuiltInFunctionESDTTransfer || len(args) != 3 ||
		!bytes.Equal(args[0], h.source.identity.token) ||
		!bytes.Equal(args[1], h.source.quantity.Bytes()) || len(args[2]) == 0 {
		return errValueEffectCompletion
	}
	retained, err := h.owner.args.ValueFunding.Read(directFTKind, identity.effect)
	if err != nil || retained == nil || !bytes.Equal(retained.Identity, h.source.priceIdentity) ||
		retained.Price.Destination != h.source.destinationGas || retained.Price.Success != h.source.successGas ||
		retained.Price.Refund != h.source.refundGas || retained.Price.Completion != h.source.completionGas {
		return keepNodeLocalFault(err, errValueEffectCompletion)
	}
	return nil
}

func (h *nativeDirectFTRefundCompletionHost) Open(identity valueEffectIdentity) (bool, error) {
	if h == nil || h.receipts == nil || h.source == nil || !sameNativeValueEffect(identity, h.source.identity) {
		return false, errValueEffectCompletion
	}
	receipt, err := h.receipts.readLocal(h.source.roles.OriginalHash)
	if err != nil || receipt == nil || receipt.Source != h.source.origin ||
		!bytes.Equal(receipt.Payer, h.source.roles.FeePayer) {
		return false, keepNodeLocalFault(err, ErrSourceReceiptInvalid)
	}
	if receipt.Completed {
		if receipt.Outcome != SourceReceiptReturned || h.applied {
			return false, ErrSourceReceiptInvalid
		}
		return false, nil
	}
	if receipt.Outcome != SourceReceiptPending {
		return false, ErrSourceReceiptInvalid
	}
	return !h.applied, nil
}

func (h *nativeDirectFTRefundCompletionHost) Apply(identity valueEffectIdentity, evidence []byte,
	completionGas uint64) (*vmcommon.VMOutput, error) {
	if h == nil || h.applied || h.source == nil || completionGas == 0 ||
		completionGas != h.source.completionGas {
		return nil, errValueEffectCompletion
	}
	if err := h.Verify(identity, evidence); err != nil {
		return nil, err
	}
	open, err := h.Open(identity)
	if err != nil || !open {
		return nil, keepNodeLocalFault(err, errValueEffectCompletion)
	}
	output, err := h.owner.creditNativeDirectFTSourceRefund(h.operation, h.header,
		h.source, h.membership.member.memberHash)
	if err != nil {
		return nil, err
	}
	if output == nil || output.ReturnCode != vmcommon.Ok {
		return nil, errValueEffectCompletion
	}
	h.applied = true
	return output, nil
}

func (o *NativeDirectHolderOwner) completeNativeDirectFTSourceRefund(operation *rollbackOperation,
	header *HeaderTimeContext, membership *recipientNativeDirectFTTerminal,
	physical directFTRecordLimits, originalBytes int, limits directFTTerminalLimits,
	provided uint64) (*vmcommon.VMOutput, error) {
	if o == nil || operation == nil || membership == nil || membership.result == nil || provided == 0 {
		return nil, errValueEffectCompletion
	}
	name, _, _ := bytes.Cut(membership.result.Data, []byte{'@'})
	if string(name) != directFTRefundResult {
		return nil, errValueEffectCompletion
	}
	source, original, err := o.readNativeDirectFTCompletionOriginal(operation, membership, physical, originalBytes)
	if err != nil {
		return nil, err
	}
	receipts, err := newSourceReceiptRecords(o.args.Setup.codec, o.args.ValueFunding.args.Limits, operation.owner)
	if err != nil {
		return nil, err
	}
	host := &nativeDirectFTRefundCompletionHost{owner: o, operation: operation, header: header,
		membership: membership, source: source, original: original, limits: limits, receipts: receipts}
	return o.completeNativeDirectFTSourceEffect(operation, header, membership, physical, originalBytes,
		limits, host, provided)
}
