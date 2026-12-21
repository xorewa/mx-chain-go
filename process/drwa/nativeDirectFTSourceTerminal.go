package drwa

import (
	"bytes"
	"math"
	"math/big"

	"github.com/multiversx/mx-chain-core-go/core/check"
	"github.com/multiversx/mx-chain-core-go/data/smartContractResult"
	nativeTx "github.com/multiversx/mx-chain-core-go/data/transaction"
	"github.com/multiversx/mx-chain-go/process/smartContract/scrCommon"
	"github.com/multiversx/mx-chain-go/state"
	"github.com/multiversx/mx-chain-go/vm"
	vmcommon "github.com/multiversx/mx-chain-vm-common-go"
)

// NativeDirectFTTerminalEconomics is an actual source-result observation. A
// nil observation means an authenticated already-completed duplicate.
type NativeDirectFTTerminalEconomics = scrCommon.NativeDirectFTTerminalEconomics

// ExecuteSourceTerminal consumes only the exact canonical native result in
// the active source block. The result's name is a selector, never a proof.
// A refund requires the installed native source credit host; an unavailable
// dependency never lets the carrier reach ordinary SCR credit.
func (o *NativeDirectHolderOwner) ExecuteSourceTerminal(result *smartContractResult.SmartContractResult,
	resultHash []byte, quote func(*nativeTx.Transaction, uint32, uint64, uint64, uint64) (*big.Int, *big.Int, error)) (*NativeDirectFTTerminalEconomics, error) {
	if o == nil || o.args.Setup == nil || o.args.Holder == nil || o.args.ValueFunding == nil ||
		check.IfNil(o.args.SourceTerminalResources) || result == nil || quote == nil ||
		len(resultHash) != o.args.Setup.codec.hasher.Size() {
		return nil, vm.DRWAConfigFault("ExecuteSourceTerminal")
	}
	coord := o.args.Setup.args.Coordinator
	producer, source := coord.ComputeId(result.SndAddr), coord.ComputeId(result.RcvAddr)
	if producer == source || source != coord.SelfId() {
		return nil, vm.DRWAConfigFault("invariant: ExecuteSourceTerminal")
	}
	finality := o.args.Holder.inputs().finality
	if finality == nil {
		return nil, vm.DRWAConfigFault("ExecuteSourceTerminal")
	}
	header, err := o.args.Setup.source.EvaluatedHeaderTimeContext()
	if err != nil {
		return nil, err
	}
	physical, originalBytes, limits, err := o.args.SourceTerminalResources.SourceTerminalBounds()
	if err != nil {
		return nil, err
	}
	membership, err := finality.readRecipientNativeDirectFTTerminal(coord, producer, resultHash)
	if err != nil {
		// The recipient reader classes this node's pools, stores and
		// metachain references at source; only a refusal is public.
		return nil, keepNodeLocalFault(err, ErrFinalityImport)
	}
	if membership == nil || membership.member == nil {
		return nil, ErrFinalityImport
	}
	raw, err := o.args.Source.ProtoMarshalizer.Marshal(result)
	if err != nil || !bytes.Equal(raw, membership.member.memberRaw) ||
		!bytes.Equal(membership.member.memberHash, resultHash) {
		return nil, errValueEffectCompletion
	}
	boundary := &RollbackContainment{stores: []state.AccountsAdapter{o.args.Setup.args.Accounts}, nativeOwned: true}
	var economics *NativeDirectFTTerminalEconomics
	err = boundary.executeOwned(func(op *rollbackOperation) ([]*vmcommon.VMOutput, error) {
		// The source record is read from its own retained store before any
		// current holder eligibility or account credit is consulted.
		record, original, e := o.readNativeDirectFTCompletionOriginal(op, membership, physical, originalBytes)
		if e != nil || record == nil || record.completionGas == 0 ||
			record.successGas > math.MaxUint64-record.completionGas ||
			record.refundGas > math.MaxUint64-record.completionGas {
			return nil, keepNodeLocalFault(e, errValueEffectCompletion)
		}
		receipts, e := newSourceReceiptRecords(o.args.Setup.codec, o.args.ValueFunding.args.Limits, boundary)
		if e != nil {
			return nil, e
		}
		pending, e := receipts.readLocal(record.roles.OriginalHash)
		if e != nil || pending == nil || !pending.SourceFeeKnown {
			return nil, keepNodeLocalFault(e, ErrSourceReceiptInvalid)
		}
		name, _, _ := bytes.Cut(result.Data, []byte{'@'})
		var output *vmcommon.VMOutput
		switch string(name) {
		case directFTSettlementResult:
			if result.GasLimit != record.successGas+record.completionGas {
				return nil, ErrCarrierUnderfunded
			}
			output, e = o.completeNativeDirectFTSourceSuccess(op, header, membership, physical,
				originalBytes, limits, record.completionGas)
		case directFTRefundResult:
			if result.GasLimit != record.refundGas+record.completionGas {
				return nil, ErrCarrierUnderfunded
			}
			output, e = o.completeNativeDirectFTSourceRefund(op, header, membership, physical,
				originalBytes, limits, record.completionGas)
		default:
			return nil, vm.DRWAConfigFault("invariant: ExecuteSourceTerminal")
		}
		if e != nil {
			return nil, e
		}
		if output == nil {
			return nil, nil // authenticated, already-completed duplicate
		}
		economics, e = o.settleNativeDirectFTTerminalEconomics(op, receipts, record, original,
			result, resultHash, membership.destination, quote)
		if e != nil {
			return nil, e
		}
		return []*vmcommon.VMOutput{output}, nil
	})
	if err != nil {
		return nil, err
	}
	return economics, nil
}
