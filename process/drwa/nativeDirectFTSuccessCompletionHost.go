package drwa

import (
	"bytes"

	"github.com/multiversx/mx-chain-core-go/core"
	"github.com/multiversx/mx-chain-core-go/core/check"
	nativeTx "github.com/multiversx/mx-chain-core-go/data/transaction"
	vmcommon "github.com/multiversx/mx-chain-vm-common-go"
)

// nativeDirectFTSuccessCompletionHost is the gated-direct success application
// inside the source's original result journal. The value was already debited
// at source and credited at destination; the existing completion owner closes
// the retained funding, OpenEffect and source receipt after this host verifies
// the exact canonical success. A refund has a distinct native credit owner.
type nativeDirectFTSuccessCompletionHost struct {
	owner      *NativeDirectHolderOwner
	header     *HeaderTimeContext
	membership *recipientNativeDirectFTTerminal
	source     *directFTSourceRecord
	original   *nativeTx.Transaction
	limits     directFTTerminalLimits
	receipts   *sourceReceiptRecords
	applied    bool
}

var _ valueCompletionHost = (*nativeDirectFTSuccessCompletionHost)(nil)

// completeNativeDirectFTSourceSuccess is the installed gated-direct success
// caller over the original source journal. Canonical membership is acquired
// by its native caller; both this method and the completion consumer recheck
// it before closing any retained effect. Refund outcomes cannot enter here.
func (o *NativeDirectHolderOwner) completeNativeDirectFTSourceSuccess(operation *rollbackOperation,
	header *HeaderTimeContext, membership *recipientNativeDirectFTTerminal,
	physical directFTRecordLimits, originalBytes int, limits directFTTerminalLimits,
	provided uint64) (*vmcommon.VMOutput, error) {
	if o == nil || operation == nil || operation.owner == nil || membership == nil ||
		membership.result == nil || provided == 0 {
		return nil, errValueEffectCompletion
	}
	name, _, _ := bytes.Cut(membership.result.Data, []byte{'@'})
	if string(name) != directFTSettlementResult {
		return nil, errValueEffectCompletion
	}
	source, original, err := o.readNativeDirectFTCompletionOriginal(operation, membership, physical, originalBytes)
	if err != nil {
		return nil, err
	}
	host, err := o.newNativeDirectFTSuccessCompletionHost(operation.owner, header, membership, source, original, limits)
	if err != nil {
		return nil, err
	}
	return o.completeNativeDirectFTSourceEffect(operation, header, membership, physical, originalBytes, limits, host, provided)
}

func (o *NativeDirectHolderOwner) newNativeDirectFTSuccessCompletionHost(boundary *RollbackContainment,
	header *HeaderTimeContext, membership *recipientNativeDirectFTTerminal,
	source *directFTSourceRecord, original *nativeTx.Transaction,
	limits directFTTerminalLimits) (*nativeDirectFTSuccessCompletionHost, error) {
	if o == nil || o.args.Setup == nil || o.args.Holder == nil || o.args.ValueFunding == nil ||
		boundary == nil || header == nil || membership == nil || membership.owner == nil || membership.member == nil ||
		membership.result == nil || source == nil || original == nil ||
		check.IfNil(o.args.Source.ProtoMarshalizer) || check.IfNil(o.args.Source.Hasher) ||
		o.args.Holder.inputs().finality == nil ||
		o.args.Holder.inputs().finality != membership.owner ||
		limits.dataBytes <= 0 || limits.baselineBytes <= 0 || limits.baselineBytes > limits.dataBytes {
		return nil, errValueEffectCompletion
	}
	receipts, err := newSourceReceiptRecords(o.args.Setup.codec, o.args.ValueFunding.args.Limits, boundary)
	if err != nil {
		return nil, err
	}
	return &nativeDirectFTSuccessCompletionHost{owner: o, header: header, membership: membership,
		source: source, original: original, limits: limits, receipts: receipts}, nil
}

func (h *nativeDirectFTSuccessCompletionHost) IsInterfaceNil() bool { return h == nil }

func (h *nativeDirectFTSuccessCompletionHost) Verify(identity valueEffectIdentity, evidence []byte) error {
	if h == nil || h.owner == nil || h.header == nil || h.membership == nil || h.membership.member == nil ||
		h.membership.result == nil || h.source == nil ||
		h.original == nil || h.receipts == nil || !sameNativeValueEffect(identity, h.source.identity) ||
		!bytes.Equal(evidence, h.membership.member.memberRaw) {
		return errValueEffectCompletion
	}
	shard, epoch, nonce, round, err := h.header.ExecutionCoordinates()
	if err != nil || shard != h.owner.args.Setup.args.Coordinator.SelfId() ||
		shard != h.source.origin.Shard || h.membership.destination.Shard == shard {
		return errValueEffectCompletion
	}
	current := SourceReceiptCoordinates{Shard: shard, Epoch: epoch, Nonce: nonce, Round: round}
	if err = h.membership.owner.currentNativeDirectFTTerminal(h.membership, current); err != nil {
		return err
	}
	result := h.membership.result
	if h.source.successGas > ^uint64(0)-h.source.completionGas ||
		result.GasLimit != h.source.successGas+h.source.completionGas {
		return errValueEffectCompletion
	}
	raw, err := h.owner.args.Source.ProtoMarshalizer.Marshal(result)
	if err != nil || !bytes.Equal(raw, evidence) ||
		!bytes.Equal(h.owner.args.Source.Hasher.Compute(string(evidence)), h.membership.member.memberHash) {
		return errValueEffectCompletion
	}
	originalHash, err := core.CalculateHash(h.owner.args.Source.ProtoMarshalizer, h.owner.args.Source.Hasher, h.original)
	if err != nil || !bytes.Equal(originalHash, h.source.roles.OriginalHash) {
		return errValueEffectCompletion
	}
	terminal, err := decodeDirectFTTerminal(h.owner.args.Setup.codec, result.Data, h.limits)
	if err != nil || terminal.kind != directFTSettlementResult ||
		!boundDirectFTTerminalOriginal(terminal, h.source, h.original, originalHash, result, h.membership.destination) {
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

func (h *nativeDirectFTSuccessCompletionHost) Open(identity valueEffectIdentity) (bool, error) {
	if h == nil || h.receipts == nil || h.source == nil || !sameNativeValueEffect(identity, h.source.identity) {
		return false, errValueEffectCompletion
	}
	receipt, err := h.receipts.readLocal(h.source.roles.OriginalHash)
	if err != nil || receipt == nil || receipt.Source != h.source.origin ||
		!bytes.Equal(receipt.Payer, h.source.roles.FeePayer) {
		return false, keepNodeLocalFault(err, ErrSourceReceiptInvalid)
	}
	if receipt.Completed {
		if receipt.Outcome != SourceReceiptSettled || h.applied {
			return false, ErrSourceReceiptInvalid
		}
		return false, nil
	}
	if receipt.Outcome != SourceReceiptPending {
		return false, ErrSourceReceiptInvalid
	}
	return !h.applied, nil
}

func (h *nativeDirectFTSuccessCompletionHost) Apply(identity valueEffectIdentity, evidence []byte,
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
	// Gated-direct success has no source-side native value delta. The
	// enclosing valueEffectCompletion owns the actual funding and OpenEffect
	// removals, followed by the source receipt's completed transition.
	h.applied = true
	return &vmcommon.VMOutput{ReturnCode: vmcommon.Ok}, nil
}
