package drwa

import (
	"bytes"
	"errors"
	"math"

	nativeTx "github.com/multiversx/mx-chain-core-go/data/transaction"
	nativeValidation "github.com/multiversx/mx-chain-go/process/transaction"
	"github.com/multiversx/mx-chain-go/state"
	"github.com/multiversx/mx-chain-go/vm"
	vmcommon "github.com/multiversx/mx-chain-vm-common-go"
)

// NativeDirectFTSourceRetainedGas reads the source writer's exact protected
// record after its original journal has applied the debit. The native V2
// owner moves all gas left after source work into the envelope without
// refunding it at the source. The one admitted direct route requires exact
// provision; no surplus-gas disposition is inferred here.
func (o *NativeDirectHolderOwner) NativeDirectFTSourceRetainedGas(tx *nativeTx.Transaction,
	auth *nativeValidation.NativeOriginalSourceAuthorization, output *vmcommon.VMOutput) (uint64, error) {
	if o == nil {
		return 0, vm.DRWAConfigFault("NativeDirectFTSourceRetainedGas")
	}
	carrier, ok := o.args.DirectSource.(*NativeDirectFTSourceCarrierOwner)
	if !ok || carrier == nil || o.args.Setup == nil || o.args.ValueFunding == nil ||
		tx == nil || auth == nil || output == nil || output.ReturnCode != vmcommon.Ok ||
		len(output.OutputAccounts) != 0 || len(output.DeletedAccounts) != 0 ||
		(output.GasRefund != nil && output.GasRefund.Sign() != 0) {
		return 0, vm.DRWAConfigFault("NativeDirectFTSourceRetainedGas")
	}
	facts := auth.Snapshot()
	if facts.Relayed || facts.Guarded || facts.SourceShard != o.args.Setup.args.Coordinator.SelfId() ||
		!auth.MatchesOriginal(tx, facts.SourceShard) ||
		o.args.Setup.args.Coordinator.ComputeId(tx.RcvAddr) == facts.SourceShard ||
		!bytes.Equal(facts.FeePayer, facts.Sender) {
		return 0, vm.DRWAConfigFault("invariant: NativeDirectFTSourceRetainedGas")
	}
	codec := o.args.Setup.codec
	key, err := directFTSourceRecordKey(codec, facts.OriginalHash)
	if err != nil {
		return 0, err
	}
	account, err := codec.state.systemAccount()
	if err != nil {
		return 0, vm.DRWALocalRecordFault("NativeDirectFTSourceRetainedGas", err)
	}
	raw, _, err := account.RetrieveValue(key)
	if err != nil {
		return 0, vm.DRWALocalRecordFault("NativeDirectFTSourceRetainedGas", err)
	} else if len(raw) == 0 {
		return 0, vm.DRWALocalRecordFault("NativeDirectFTSourceRetainedGas")
	}
	domain, err := carrier.domain()
	if err != nil {
		return 0, err
	}
	limits := carrier.limits()
	if limits.recordBytes <= 0 || limits.amountBytes <= 0 || limits.amountBytes > limits.recordBytes || limits.recordBytes > codec.maxBytes {
		return 0, vm.DRWAConfigFault("NativeDirectFTSourceRetainedGas limits")
	}
	record, err := decodeDirectFTSourceRecord(codec, domain, raw, limits)
	if err != nil {
		return 0, vm.DRWAKeepClass(err, err)
	}
	if !bytes.Equal(record.roles.OriginalHash, facts.OriginalHash) ||
		!bytes.Equal(record.roles.Sender, tx.SndAddr) || !bytes.Equal(record.destination, tx.RcvAddr) {
		return 0, vm.DRWALocalRecordFault("NativeDirectFTSourceRetainedGas", err)
	}
	state, err := o.args.ValueFunding.Read(directFTKind, record.identity.effect)
	if err != nil {
		return 0, vm.DRWAKeepClass(err, err)
	}
	if state == nil || state.Phase != CarrierOpen || state.Legs != 1 ||
		!bytes.Equal(state.Identity, record.priceIdentity) ||
		state.Price.Destination != record.destinationGas || state.Price.Success != record.successGas ||
		state.Price.Refund != record.refundGas || state.Price.Completion != record.completionGas ||
		state.Price.Source == 0 {
		return 0, vm.DRWALocalRecordFault("NativeDirectFTSourceRetainedGas", err)
	}
	leg, err := carrierLegGas(state.Price)
	if err != nil || leg == 0 || state.Price.Source > math.MaxUint64-leg ||
		output.GasRemaining != leg || output.GasRemaining >= tx.GasLimit {
		return 0, keepNodeLocalFault(err, ErrCarrierUnderfunded)
	}
	receiptKey, err := sourceReceiptKey(codec, facts.OriginalHash)
	if err != nil {
		return 0, err
	}
	receiptRaw, _, err := account.RetrieveValue(receiptKey)
	if err != nil {
		return 0, vm.DRWALocalRecordFault("NativeDirectFTSourceRetainedGas", err)
	}
	receipt, err := decodeSourceReceipt(codec, facts.OriginalHash, receiptRaw)
	if err != nil {
		return 0, vm.DRWAKeepClass(err, err)
	}
	if receipt.Outcome != SourceReceiptPending || receipt.Completed || receipt.SourceFeeKnown ||
		!bytes.Equal(receipt.Payer, facts.FeePayer) {
		return 0, vm.DRWALocalRecordFault("NativeDirectFTSourceRetainedGas", ErrSourceReceiptInvalid, err)
	}
	return leg, nil
}

// NativeDirectFTSourceEnvelope uses the exact context retained by the source
// debit. The dependency commitment is an explicit empty fifth Batch item.
func (o *NativeDirectHolderOwner) NativeDirectFTSourceEnvelope(tx *nativeTx.Transaction,
	auth *nativeValidation.NativeOriginalSourceAuthorization) ([]byte, error) {
	if o == nil || tx == nil || auth == nil || o.args.Setup == nil || o.args.Setup.codec == nil {
		return nil, vm.DRWAConfigFault("native direct FT source envelope")
	}
	codec := o.args.Setup.codec
	facts := auth.Snapshot()
	if facts.Guarded || facts.Relayed || !auth.MatchesOriginal(tx, o.args.Setup.args.Coordinator.SelfId()) {
		return nil, vm.DRWAContextChanged(nil)
	}
	key, err := directFTSourceRecordKey(codec, facts.OriginalHash)
	if err != nil {
		return nil, err
	}
	account, err := codec.state.systemAccount()
	if err != nil {
		return nil, vm.DRWALocalRecordFault("direct FT source account", err)
	}
	raw, _, err := account.RetrieveValue(key)
	if err != nil {
		return nil, vm.DRWALocalRecordFault("direct FT source record", err)
	}
	if len(raw) == 0 {
		return nil, vm.DRWALocalRecordFault("direct FT source record")
	}
	fields, err := codec.unframeBatch(true, raw, 8)
	if err != nil {
		return nil, vm.DRWAKeepClass(err, err)
	}
	carrier, ok := o.args.DirectSource.(*NativeDirectFTSourceCarrierOwner)
	if !ok || carrier == nil {
		return nil, vm.DRWAConfigFault("direct FT source carrier")
	}
	domain, err := carrier.domain()
	if err != nil {
		return nil, err
	}
	limits := carrier.limits()
	if limits.recordBytes <= 0 || limits.amountBytes <= 0 || limits.amountBytes > limits.recordBytes || limits.recordBytes > codec.maxBytes {
		return nil, vm.DRWAConfigFault("native direct FT source carrier limits")
	}
	record, err := decodeDirectFTSourceRecord(codec, domain, raw, limits)
	if err != nil {
		return nil, vm.DRWAKeepClass(err, err)
	}
	if !bytes.Equal(record.roles.Sender, tx.SndAddr) || !bytes.Equal(record.destination, tx.RcvAddr) {
		return nil, vm.DRWALocalRecordFault("direct FT source record")
	}
	envelope, err := codec.frameBatch(true, []byte("DRWA/VALUE_ENVELOPE/experimental1"), directFTU32(1), tx.Data, fields[3], nil)
	if err != nil {
		return nil, vm.DRWAConfigFault("direct FT source envelope bound", err)
	}
	return envelope, nil
}

// MarkNativeDirectFTSourceFeePaid is the protected handoff from the native
// source fee calculation. V2 calls it only after verifying the exact fee and
// retained leg, immediately before its no-error fee publication. This flag
// is required again by canonical source terminalization.
func (o *NativeDirectHolderOwner) MarkNativeDirectFTSourceFeePaid(tx *nativeTx.Transaction,
	auth *nativeValidation.NativeOriginalSourceAuthorization, output *vmcommon.VMOutput, leg uint64, envelopeHash []byte) error {
	actual, err := o.NativeDirectFTSourceRetainedGas(tx, auth, output)
	if err != nil {
		return vm.DRWAKeepClass(err, err)
	}
	if actual != leg || len(envelopeHash) != o.args.Setup.codec.hasher.Size() {
		return vm.DRWAContextChanged(nil)
	}
	// V2 calls this while the original's native account journal is still
	// open. Borrow its current snapshot; a committed-root constructor would
	// reject the actual debit and make the fee handoff unreachable.
	boundary := &RollbackContainment{stores: []state.AccountsAdapter{o.args.Setup.args.Accounts}, nativeOwned: true}
	receipts, err := newSourceReceiptRecords(o.args.Setup.codec, o.args.ValueFunding.args.Limits, boundary)
	if err != nil {
		return vm.DRWAConfigFault("NativeDirectFTSourceFeePaid", err)
	}
	hash := auth.Snapshot().OriginalHash
	return boundary.executeOwned(func(op *rollbackOperation) ([]*vmcommon.VMOutput, error) {
		current, e := receipts.readLocal(hash)
		if e != nil {
			return nil, vm.DRWAKeepClass(e, e)
		}
		if current == nil || current.SourceFeeKnown || current.Completed ||
			current.Outcome != SourceReceiptPending || !bytes.Equal(current.Payer, tx.SndAddr) {
			return nil, ErrSourceReceiptInvalid
		}
		next := *current
		next.SourceFeeKnown = true
		next.EnvelopeHash = bytes.Clone(envelopeHash)
		if e = receipts.write(op, next); e != nil {
			// The receipt writer's invalid encoding, missing predecessor and
			// conflicting transition are shared-record refusals. A retained
			// budget or native journal fault after the source debit belongs to
			// this node; an already classified pending/read fault keeps its class.
			switch vm.ClassOfDRWAError(e) {
			case vm.DRWAPending:
				return nil, e
			case vm.DRWANodeLocal:
				return nil, vm.DRWAMarkNodeLocal(e)
			}
			if errors.Is(e, ErrSourceReceiptInvalid) {
				return nil, e
			}
			if errors.Is(e, errScopedAdmission) {
				return nil, vm.DRWAContextChanged(e)
			}
			return nil, vm.DRWALocalRecordFault("NativeDirectFTSourceFeePaid write", e)
		}
		return nil, nil
	})
}
