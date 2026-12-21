package drwa

import (
	"bytes"
	"math"

	nativeTx "github.com/multiversx/mx-chain-core-go/data/transaction"
	nativeValidation "github.com/multiversx/mx-chain-go/process/transaction"
	"github.com/multiversx/mx-chain-go/state"
	"github.com/multiversx/mx-chain-go/vm"
	vmcommon "github.com/multiversx/mx-chain-vm-common-go"
)

// NativeDirectFTSourceRetainedGas reads the source writer's exact protected
// record after its original journal has applied the debit. The native V2
// owner uses this observation to account the source fee without refunding the
// leg that the accepted effect has reserved. The one admitted direct route
// requires exact provision; no surplus-gas disposition is inferred here.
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
		return 0, err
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
	record, err := decodeDirectFTSourceRecord(codec, domain, raw, carrier.limits())
	if err != nil || !bytes.Equal(record.roles.OriginalHash, facts.OriginalHash) ||
		!bytes.Equal(record.roles.Sender, tx.SndAddr) || !bytes.Equal(record.destination, tx.RcvAddr) {
		return 0, vm.DRWALocalRecordFault("NativeDirectFTSourceRetainedGas")
	}
	state, err := o.args.ValueFunding.Read(directFTKind, record.identity.effect)
	if err != nil || state == nil || state.Phase != CarrierOpen || state.Legs != 1 ||
		!bytes.Equal(state.Identity, record.priceIdentity) ||
		state.Price.Destination != record.destinationGas || state.Price.Success != record.successGas ||
		state.Price.Refund != record.refundGas || state.Price.Completion != record.completionGas ||
		state.Price.Source == 0 {
		return 0, vm.DRWALocalRecordFault("NativeDirectFTSourceRetainedGas")
	}
	leg, err := carrierLegGas(state.Price)
	if err != nil || leg == 0 || state.Price.Source > math.MaxUint64-leg ||
		output.GasRemaining != state.Price.Source+leg || leg >= tx.GasLimit {
		return 0, keepNodeLocalFault(err, ErrCarrierUnderfunded)
	}
	receiptKey, err := sourceReceiptKey(codec, facts.OriginalHash)
	if err != nil {
		return 0, err
	}
	receiptRaw, _, err := account.RetrieveValue(receiptKey)
	if err != nil {
		return 0, err
	}
	receipt, err := decodeSourceReceipt(codec, facts.OriginalHash, receiptRaw)
	if err != nil || receipt.Outcome != SourceReceiptPending || receipt.Completed || receipt.SourceFeeKnown ||
		!bytes.Equal(receipt.Payer, facts.FeePayer) {
		return 0, ErrSourceReceiptInvalid
	}
	return leg, nil
}

// MarkNativeDirectFTSourceFeePaid is the protected handoff from the native
// source fee calculation. V2 calls it only after verifying the exact fee and
// retained leg, immediately before its no-error fee publication. This flag
// is required again by canonical source terminalization.
func (o *NativeDirectHolderOwner) MarkNativeDirectFTSourceFeePaid(tx *nativeTx.Transaction,
	auth *nativeValidation.NativeOriginalSourceAuthorization, output *vmcommon.VMOutput, leg uint64) error {
	actual, err := o.NativeDirectFTSourceRetainedGas(tx, auth, output)
	if err != nil || actual != leg {
		return vm.DRWAContextChanged(nil)
	}
	// V2 calls this while the original's native account journal is still
	// open. Borrow its current snapshot; a committed-root constructor would
	// reject the actual debit and make the fee handoff unreachable.
	boundary := &RollbackContainment{stores: []state.AccountsAdapter{o.args.Setup.args.Accounts}, nativeOwned: true}
	receipts, err := newSourceReceiptRecords(o.args.Setup.codec, o.args.ValueFunding.args.Limits, boundary)
	if err != nil {
		return err
	}
	hash := auth.Snapshot().OriginalHash
	return boundary.executeOwned(func(op *rollbackOperation) ([]*vmcommon.VMOutput, error) {
		current, e := receipts.readLocal(hash)
		if e != nil || current == nil || current.SourceFeeKnown || current.Completed ||
			current.Outcome != SourceReceiptPending || !bytes.Equal(current.Payer, tx.SndAddr) {
			return nil, keepNodeLocalFault(e, ErrSourceReceiptInvalid)
		}
		next := *current
		next.SourceFeeKnown = true
		return nil, receipts.write(op, next)
	})
}
