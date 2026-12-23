package processorV2

import (
	"bytes"
	"errors"
	"fmt"
	"math"
	"math/big"

	"github.com/multiversx/mx-chain-core-go/core/check"
	"github.com/multiversx/mx-chain-core-go/data/transaction"
	vmData "github.com/multiversx/mx-chain-core-go/data/vm"
	"github.com/multiversx/mx-chain-go/process"
	nativeTx "github.com/multiversx/mx-chain-go/process/transaction"
	"github.com/multiversx/mx-chain-go/state"
	"github.com/multiversx/mx-chain-go/vm"
	vmcommon "github.com/multiversx/mx-chain-vm-common-go"
)

// The actual installed original holder owner implements the separate P03
// interface; the existing value interface and all ordinary paths are unchanged.
type nativeHolderDecisionOriginalOwner interface {
	SelectHolderDecisionOriginal(*transaction.Transaction) bool
	ExecuteHolderDecisionOriginal(*transaction.Transaction, *nativeTx.LeaseOriginalAuthentication,
		*vmcommon.ContractCallInput, func(*vmcommon.VMOutput, func() error) error) (*vmcommon.VMOutput, error)
}

func (sc *scProcessor) SelectDRWAHolderDecisionOriginal(tx *transaction.Transaction) bool {
	owner, ok := sc.drwaDirectHolderOwner.(nativeHolderDecisionOriginalOwner)
	return ok && !check.IfNil(sc.drwaDirectHolderOwner) && owner.SelectHolderDecisionOriginal(tx)
}

// ExecuteDRWAHolderDecisionOriginal uses the existing native payment/nonce
// and output/fee owner exactly once. The decision writer owns the one
// post-payment original rollback and invokes the native terminal continuation
// while still inside it; the association is completed before publication.
func (sc *scProcessor) ExecuteDRWAHolderDecisionOriginal(tx *transaction.Transaction, sender, destination state.UserAccountHandler,
	auth *nativeTx.LeaseOriginalAuthentication) (vmcommon.ReturnCode, error) {
	owner, ok := sc.drwaDirectHolderOwner.(nativeHolderDecisionOriginalOwner)
	if !ok || check.IfNil(sc.drwaDirectHolderOwner) || tx == nil || auth == nil || auth.Guarded() || auth.Relayed() ||
		!owner.SelectHolderDecisionOriginal(tx) || check.IfNil(sender) || check.IfNil(destination) ||
		!bytes.Equal(sender.AddressBytes(), tx.SndAddr) || !bytes.Equal(destination.AddressBytes(), tx.RcvAddr) ||
		!sc.isSelfShard(tx.SndAddr) || !sc.isSelfShard(tx.RcvAddr) || tx.Value == nil || tx.Value.Sign() != 0 ||
		!auth.NativeSourceAuthorization().MatchesOriginal(tx, sc.shardCoordinator.SelfId()) {
		return vmcommon.ExecutionFailed, vm.DRWAConfigFault("invariant: ExecuteDRWAHolderDecisionOriginal")
	}
	if sender.GetBalance() == nil || sender.GetNonce() != tx.Nonce || tx.Nonce == math.MaxUint64 {
		return vmcommon.ExecutionFailed, vm.DRWAConfigFault("invariant: ExecuteDRWAHolderDecisionOriginal")
	}
	initial := new(big.Int).Set(sender.GetBalance())
	charged := sc.economicsFee.ComputeTxFee(tx)
	if charged == nil || charged.Sign() < 0 || initial.Cmp(charged) < 0 {
		return vmcommon.ExecutionFailed, vm.DRWAConfigFault("invariant: ExecuteDRWAHolderDecisionOriginal")
	}
	charged = new(big.Int).Set(charged)
	sc.blockChainHook.ResetCounters()
	defer sc.printBlockchainHookCounters(tx)
	failure := NewFailureContext()
	code, input, hash, err := sc.prepareExecution(tx, sender, destination, true, failure)
	if err != nil || code != vmcommon.Ok || input == nil || !bytes.Equal(hash, auth.Hash()) ||
		input.CallType != vmData.DirectCall || input.GasLocked != 0 {
		return vmcommon.ExecutionFailed, vm.DRWALocalRecordFault("store: ExecuteDRWAHolderDecisionOriginal", err)
	}
	moveGas := sc.economicsFee.ComputeGasLimit(tx)
	if moveGas > tx.GasLimit || input.GasProvided != tx.GasLimit-moveGas {
		return vmcommon.ExecutionFailed, vm.DRWAConfigFault("invariant: ExecuteDRWAHolderDecisionOriginal")
	}
	postPayment := new(big.Int).Sub(initial, charged)
	payer, err := sc.getAccountFromAddress(tx.SndAddr)
	if err != nil || check.IfNil(payer) || payer.GetBalance() == nil || payer.GetNonce() != tx.Nonce+1 ||
		payer.GetBalance().Cmp(postPayment) != 0 {
		return vmcommon.ExecutionFailed, vm.DRWALocalRecordFault("store: ExecuteDRWAHolderDecisionOriginal", err)
	}
	if input.GasProvided == 0 {
		// A decision signed with only its move-balance gas: the transaction's
		// own content, an ordinary failed transaction.
		return sc.refuseNativeHolderDecisionOriginal(tx, hash, payer, failure)
	}
	var published *vmcommon.VMOutput
	out, err := owner.ExecuteHolderDecisionOriginal(tx, auth, input, func(output *vmcommon.VMOutput, complete func() error) error {
		if published != nil || complete == nil {
			return vm.DRWAConfigFault("invariant: ExecuteDRWAHolderDecisionOriginal")
		}
		if err := sc.finishNativeHolderDecisionOriginal(tx, auth, input, hash, output, failure, postPayment, charged, complete); err != nil {
			return err
		}
		published = output
		return nil
	})
	if err != nil && out == nil && published == nil && errors.Is(err, vm.ErrDRWADirectHolderRefused) && !errors.Is(err, vm.ErrDRWAExecution) {
		return sc.refuseNativeHolderDecisionOriginal(tx, hash, payer, failure)
	}
	if err != nil {
		return vmcommon.ExecutionFailed, vm.DRWAKeepClass(err, err)
	}
	if out == nil || out != published || out.ReturnCode != vmcommon.Ok {
		return vmcommon.ExecutionFailed, vm.DRWAConfigFault("invariant: ExecuteDRWAHolderDecisionOriginal")
	}
	return vmcommon.Ok, nil
}

// refuseNativeHolderDecisionOriginal ends a decision original refused by its
// own content the way the native built-in path ends a refused original
// (ExecuteBuiltInFunction, processIfErrorWithAddedLogs): the post-payment
// snapshot is restored, the nonce stays consumed, the fee is the failed
// transaction's fee and no DRWA effect remains. Only a failure of that
// native failure processing itself is a node fault.
func (sc *scProcessor) refuseNativeHolderDecisionOriginal(tx *transaction.Transaction, hash []byte,
	payer state.UserAccountHandler, failure *failureContext) (vmcommon.ReturnCode, error) {
	failure.setMessage("DRWA native operation refused")
	failure.setGasLocked(0)
	err := sc.resolveFailedTransaction(payer, tx, hash)
	if processErr := sc.processIfErrorWithAddedLogs(payer, tx, failure); processErr != nil {
		return vmcommon.ExecutionFailed, processErr
	}
	return vmcommon.UserError, err
}

// finishNativeHolderDecisionOriginal reuses the existing V2 native direct
// completion helpers. No holder fee is charged here: the original payment
// already ran and the writer reserved actual work from its native gas pool.
// An ambiguous or unavailable terminal dependency is fatal to the original
// journal, not an invented business refusal or a second refund.
func (sc *scProcessor) finishNativeHolderDecisionOriginal(tx *transaction.Transaction, auth *nativeTx.LeaseOriginalAuthentication,
	input *vmcommon.ContractCallInput, hash []byte, output *vmcommon.VMOutput, failure *failureContext, postPayment, charged *big.Int, complete func() error) error {
	if output == nil || output.ReturnCode != vmcommon.Ok || output.GasRemaining >= input.GasProvided ||
		len(output.OutputAccounts) != 0 || len(output.DeletedAccounts) != 0 || input.CallType != vmData.DirectCall ||
		postPayment == nil || charged == nil {
		return vm.DRWAConfigFault("invariant: finishNativeHolderDecisionOriginal")
	}
	_, dstType, _ := sc.txTypeHandler.ComputeTransactionType(tx)
	if dstType != process.BuiltInFunctionCall {
		return vm.DRWAConfigFault("invariant: finishNativeHolderDecisionOriginal")
	}
	builtinUsed, err := sc.computeBuiltInFuncGasUsed(dstType, input.Function, input.GasProvided, output.GasRemaining, false)
	if err != nil {
		return err
	}
	if err = sc.gasConsumedChecks(tx, input.GasProvided, input.GasLocked, output); err != nil {
		return err
	}
	sender, err := sc.getAccountFromAddress(tx.SndAddr)
	if err != nil || check.IfNil(sender) || sender.GetBalance() == nil || !bytes.Equal(sender.AddressBytes(), tx.SndAddr) ||
		sender.GetNonce() != tx.Nonce+1 || sender.GetBalance().Cmp(postPayment) != 0 {
		return vm.DRWAContextChanged(err)
	}
	before := new(big.Int).Set(sender.GetBalance())
	async, results, err := sc.processSCOutputAccounts(&input.VMInput, output, tx, hash)
	if err != nil || async || len(results) != 0 {
		return vm.DRWAConfigFault("invariant: finishNativeHolderDecisionOriginal", err)
	}
	afterBuiltin, err := sc.isSameShardSCExecutionAfterBuiltInFunc(tx, input, output)
	if err != nil || afterBuiltin.isSCCallSelfShard {
		return vm.DRWAConfigFault("invariant: finishNativeHolderDecisionOriginal", err)
	}
	// The selected positive writer gas profile must not need the native
	// excess-gas penalty. Never turn a penalized native result into success
	// or record a gas penalty ahead of a still-unverified association.
	if isTooMuchGasProvided(input.GasProvided, output.GasRemaining, sc.economicsFee) {
		// The gas limit is the transaction's own content: a public refusal.
		return vm.NewDRWAPublicError("DRWA native operation refused",
			fmt.Errorf("%w: gas provided exceeds the accepted factor", vm.ErrDRWADirectHolderRefused))
	}
	results, code, err := sc.completeOutputProcessingAndCreateCallback(&outputDataFromCall{
		vmInput: &input.VMInput, vmOutput: output, txHash: hash, tx: tx,
		scrTxs: results, acntSnd: sender, createdAsyncCallback: async, failureContext: failure,
	})
	if err != nil || code != vmcommon.Ok {
		return vm.DRWALocalRecordFault("store: finishNativeHolderDecisionOriginal", err)
	}
	if err = sc.checkSCRSizeInvariant(results); err != nil {
		return err
	}
	if err = sc.verifyLocalDRWAOriginalCompletion(tx, hash, output, results, before, auth); err != nil {
		return err
	}
	// Match the actual original debit and ordinary native refund to the
	// native fee owner before allowing the private success association.
	fee, reward := sc.computeTotalConsumedFeeAndDevRwd(tx, output, builtinUsed)
	if len(results) != 1 || results[0].GetValue() == nil || fee == nil || reward == nil ||
		fee.Sign() < 0 || reward.Sign() != 0 || fee.Cmp(new(big.Int).Sub(charged, results[0].GetValue())) != 0 {
		return vm.DRWAConfigFault("invariant: finishNativeHolderDecisionOriginal")
	}
	// No positive owner214 association follows publication. Complete this
	// private native writer continuation before the sole native fee/result.
	if err = complete(); err != nil {
		return err
	}
	// The native publisher appends its ordinary completed-event logs.
	// Keep the writer's exact empty output observation unchanged for its
	// final same-journal identity check; only the native publication copy
	// acquires the existing native log.
	publication := *output
	code, err = sc.finishSCExecution(results, hash, tx, &publication, builtinUsed)
	if code != vmcommon.Ok {
		return vm.DRWAConfigFault("invariant: finishNativeHolderDecisionOriginal", err)
	}
	return err
}
