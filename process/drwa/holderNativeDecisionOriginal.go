package drwa

import (
	"bytes"
	"errors"
	"fmt"
	"slices"

	nativeTx "github.com/multiversx/mx-chain-core-go/data/transaction"
	nativeValidation "github.com/multiversx/mx-chain-go/process/transaction"
	"github.com/multiversx/mx-chain-go/state"
	"github.com/multiversx/mx-chain-go/vm"
	vmcommon "github.com/multiversx/mx-chain-vm-common-go"
)

// nativeHolderDecisionExecution belongs to one original native destination
// journal. It holds the detached authenticated original, the exact admitted
// byte frame, and the single registered writer. It is never a public proof.
type nativeHolderDecisionExecution struct {
	owner         *NativeDirectHolderOwner
	writer        *HolderNativeWriter
	operation     *rollbackOperation
	original      *nativeTx.Transaction
	source        *nativeValidation.NativeOriginalSourceAuthorization
	selected      nativeHolderDecisionOriginal
	hash          []byte
	shard         uint32
	terminalReady bool
}

func (e *nativeHolderDecisionExecution) IsInterfaceNil() bool { return e == nil }

func (e *nativeHolderDecisionExecution) stillOriginal(op *rollbackOperation, writer *HolderNativeWriter) bool {
	if e == nil || e.owner == nil || e.writer == nil || e.writer != writer || op == nil ||
		op != e.operation || op.holderSuccessOriginal != e || e.original == nil ||
		e.source == nil || !e.source.MatchesOriginal(e.original, e.shard) || len(e.hash) != 32 {
		return false
	}
	facts := e.source.Snapshot()
	if facts.Relayed || facts.SourceShard != e.shard || !bytes.Equal(facts.OriginalHash, e.hash) ||
		!bytes.Equal(facts.Sender, e.original.SndAddr) || !bytes.Equal(facts.FeePayer, e.original.SndAddr) {
		return false
	}
	actual, err := e.owner.parseHolderDecisionOriginal(e.original)
	if err != nil || actual.class != e.selected.class || actual.name != e.selected.name ||
		!bytes.Equal(actual.body, e.selected.body) || !bytes.Equal(actual.certificates, e.selected.certificates) {
		return false
	}
	before, beforeShard := e.selected.header.HeaderIdentity()
	after, afterShard := actual.header.HeaderIdentity()
	return beforeShard == e.shard && afterShard == e.shard && len(before) == 32 && bytes.Equal(before, after)
}

func (e *nativeHolderDecisionExecution) verifyHolderOriginal(op *rollbackOperation, writer *HolderNativeWriter, request HolderDecisionRequest) (holderNativeOriginalIdentity, error) {
	var none holderNativeOriginalIdentity
	if !e.stillOriginal(op, writer) || e.terminalReady || request.Class != e.selected.class ||
		!bytes.Equal(request.Holder, e.original.RcvAddr) || !bytes.Equal(request.Body, e.selected.body) ||
		!bytes.Equal(request.Certificate, e.selected.certificates) {
		return none, ErrHolderDecisionAdmission
	}
	return holderNativeOriginalIdentity{hash: bytes.Clone(e.hash), sourceShard: e.shard, destinationShard: e.shard}, nil
}

func (e *nativeHolderDecisionExecution) verifyHolderOriginalTerminal(op *rollbackOperation, writer *HolderNativeWriter, identity holderNativeOriginalIdentity) error {
	if !e.stillOriginal(op, writer) || !e.terminalReady || identity.sourceShard != e.shard ||
		identity.destinationShard != e.shard || !bytes.Equal(identity.hash, e.hash) {
		return ErrHolderDecisionAdmission
	}
	return nil
}

// originalHolderDecisionExecution validates only the existing original
// authentication capability and the physical decision frame. The writer
// independently owns all business authority, storage and resource admission.
func (o *NativeDirectHolderOwner) originalHolderDecisionExecution(tx *nativeTx.Transaction, auth *nativeValidation.LeaseOriginalAuthentication,
	input *vmcommon.ContractCallInput) (*nativeHolderDecisionExecution, error) {
	if o == nil || tx == nil || auth == nil || auth.Relayed() || auth.Guarded() ||
		checkNativeValueOriginalShape(tx, input) != nil ||
		!sameNativeOriginalRelayer(tx, input, auth) || !bytes.Equal(input.CurrentTxHash, auth.Hash()) ||
		!bytes.Equal(input.OriginalTxHash, auth.Hash()) || !bytes.Equal(input.PrevTxHash, auth.Hash()) ||
		!bytes.Equal(input.TxGuardian, tx.GuardianAddr) ||
		(len(input.OriginalCallerAddr) != 0 && !bytes.Equal(input.OriginalCallerAddr, tx.SndAddr)) {
		return nil, ErrHolderDecisionAdmission
	}
	selected, err := o.parseHolderDecisionOriginal(tx)
	if err != nil || input.Function != selected.name || !slices.EqualFunc(input.Arguments, [][]byte{selected.body, selected.certificates}, bytes.Equal) {
		return nil, keepNodeLocalFault(err, ErrHolderDecisionAdmission)
	}
	shard := o.args.Holder.args.Coordinator.SelfId()
	source := auth.NativeSourceAuthorization()
	if !source.MatchesOriginal(tx, shard) || len(auth.Hash()) != 32 {
		return nil, ErrHolderDecisionAdmission
	}
	writer, ok := o.args.Holder.inputs().authority.(*HolderNativeWriter)
	if !ok || writer == nil || writer.admission != o.args.Holder || o.args.Holder.NativeHolderPolicy() == nil {
		return nil, ErrHolderDecisionAdmission
	}
	// Freeze the exact native original with the same native marshaller used
	// by the original authentication owner. No independent hash or receipt.
	raw, err := o.args.Source.ProtoMarshalizer.Marshal(tx)
	if err != nil {
		return nil, err
	}
	frozen := &nativeTx.Transaction{}
	if err = o.args.Source.ProtoMarshalizer.Unmarshal(frozen, raw); err != nil {
		return nil, err
	}
	if !source.MatchesOriginal(frozen, shard) {
		return nil, ErrHolderDecisionAdmission
	}
	return &nativeHolderDecisionExecution{owner: o, writer: writer, original: frozen, source: source,
		selected: selected, hash: auth.Hash(), shard: shard}, nil
}

func exactHolderDecisionOutput(output *vmcommon.VMOutput, gas uint64) bool {
	return output != nil && output.ReturnCode == vmcommon.Ok && output.GasRemaining == gas &&
		output.ReturnMessage == "" && (output.GasRefund == nil || output.GasRefund.Sign() == 0) &&
		len(output.OutputAccounts) == 0 && len(output.DeletedAccounts) == 0 && len(output.TouchedAccounts) == 0 &&
		len(output.ReturnData) == 0 && len(output.Logs) == 0
}

// ExecuteHolderDecisionOriginal runs the selected decision only within the
// original native terminal owner's continuation. The actual V2 owner must
// complete the native accounting and result checks before invoking complete
// exactly once, then finish its existing output publication. Any error aborts
// the same journal and cannot publish an owner214 association as success.
func (o *NativeDirectHolderOwner) ExecuteHolderDecisionOriginal(tx *nativeTx.Transaction, auth *nativeValidation.LeaseOriginalAuthentication,
	input *vmcommon.ContractCallInput, finish func(*vmcommon.VMOutput, func() error) error) (result *vmcommon.VMOutput, resultErr error) {
	// A refusal decided by the transaction's own content (frame, admission,
	// gas) is the same public refusal ExecuteOriginal gives a supply or value
	// original: an ordinary failed transaction, never a block-aborting DRWA
	// execution fault. Containment and journal failures keep ErrDRWAExecution,
	// and so does a cause that depends on this node's own availability (a
	// missing trie node, an unavailable validator set, or the holder's
	// retained local history read), even under a refusal sentinel: another node that can serve the
	// read applies the decision (entry 326; nodeLocalRefusal.go).
	defer func() {
		resultErr = holderDecisionOutcome(resultErr)
	}()
	if finish == nil {
		return nil, vm.DRWAConfigFault("ExecuteHolderDecisionOriginal")
	}
	execution, err := o.originalHolderDecisionExecution(tx, auth, input)
	if err != nil {
		return nil, err
	}
	boundary := &RollbackContainment{stores: []state.AccountsAdapter{o.args.Holder.args.Accounts}, nativeOwned: true}
	var output *vmcommon.VMOutput
	remaining := input.GasProvided
	err = boundary.executeOwned(func(op *rollbackOperation) ([]*vmcommon.VMOutput, error) {
		execution.operation = op
		op.holderSuccessOriginal = execution
		observations, e := execution.writer.StageOwnedNativeDecision(op, execution.selected.class, execution.original.RcvAddr,
			execution.selected.body, execution.selected.certificates, func(gas uint64) error {
				// Every amount comes from the actual writer resource owner;
				// all are reserved against the one original native gas pool.
				if gas == 0 || gas > remaining {
					return ErrCarrierUnderfunded
				}
				remaining -= gas
				return nil
			})
		if e != nil {
			return nil, e
		}
		if len(observations) < 1 || len(observations) > 2 || remaining >= input.GasProvided {
			return nil, ErrHolderDecisionAdmission
		}
		for _, observation := range observations {
			if !exactHolderDecisionOutput(observation, 0) {
				return nil, ErrHolderDecisionAdmission
			}
		}
		output = &vmcommon.VMOutput{ReturnCode: vmcommon.Ok, GasRemaining: remaining}
		completed := false
		e = finish(output, func() error {
			if completed {
				// A second continuation is misuse of this node's terminal
				// owner after the association was written. Poison the journal,
				// retaining the containment cause as a local execution fault.
				misuse := op.withWrite(boundary, o.args.Holder.args.Accounts, func() error { return vm.DRWAContextChanged(nil) })
				return vm.DRWAContextChanged(misuse)
			}
			if !execution.stillOriginal(op, execution.writer) || !exactHolderDecisionOutput(output, remaining) {
				// A swallowed invalid terminal continuation must fail the
				// original journal just like a swallowed writer error.
				return op.withWrite(boundary, o.args.Holder.args.Accounts, func() error { return vm.DRWAContextChanged(nil) })
			}
			// This is the original V2 terminal continuation, not an
			// external certificate or caller-supplied historical proof.
			execution.terminalReady = true
			if completeErr := op.completeHolderSuccess(execution.writer); completeErr != nil {
				return completeErr
			}
			completed = true
			return nil
		})
		if e != nil && !completed && errors.Is(e, vm.ErrDRWADirectHolderRefused) && !errors.Is(e, vm.ErrDRWAExecution) {
			// The native terminal owner refused the original before the
			// private completion: the journal rolls back, the refusal stays public.
			return nil, e
		}
		if e != nil {
			return nil, vm.DRWAKeepClass(e, e)
		}
		if !completed || !op.holderSuccessWritten || !exactHolderDecisionOutput(output, remaining) {
			return nil, vm.DRWAContextChanged(nil)
		}
		return []*vmcommon.VMOutput{output}, nil
	})
	if err != nil {
		if boundary.failure != nil {
			return nil, vm.DRWAConfigFault("ExecuteHolderDecisionOriginal", err)
		}
		return nil, err
	}
	if output == nil || output.ReturnCode != vmcommon.Ok {
		return nil, vm.DRWAConfigFault("invariant: ExecuteHolderDecisionOriginal")
	}
	return output, nil
}

// holderDecisionOutcome maps only content refusals to the public refusal.
// A node-local cause stops this node, under any sentinel.
func holderDecisionOutcome(err error) error {
	if err == nil || errors.Is(err, vm.ErrDRWAExecution) {
		return err
	}
	if nodeLocalFault(err) {
		return vm.DRWAMarkNodeLocal(err)
	}
	if nativeDirectHolderRefusal(err) {
		return vm.NewDRWAPublicError("DRWA native operation refused", fmt.Errorf("%w: %w", vm.ErrDRWADirectHolderRefused, err))
	}
	return err
}
