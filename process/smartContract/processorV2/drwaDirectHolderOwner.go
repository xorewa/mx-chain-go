package processorV2

import (
	"bytes"
	"errors"
	"math/big"

	"github.com/multiversx/mx-chain-core-go/core"

	"github.com/multiversx/mx-chain-core-go/core/check"
	"github.com/multiversx/mx-chain-core-go/data"
	"github.com/multiversx/mx-chain-core-go/data/smartContractResult"
	"github.com/multiversx/mx-chain-core-go/data/transaction"
	vmData "github.com/multiversx/mx-chain-core-go/data/vm"
	nativeTx "github.com/multiversx/mx-chain-go/process/transaction"
	"github.com/multiversx/mx-chain-go/state"
	"github.com/multiversx/mx-chain-go/vm"
	vmcommon "github.com/multiversx/mx-chain-vm-common-go"
)

// SelectDRWADirectHolderOriginal is invoked only by the original transaction
// processor. The owner's classification is not a capability to execute.
func (sc *scProcessor) SelectDRWADirectHolderOriginal(tx *transaction.Transaction) bool {
	return !check.IfNil(sc.drwaDirectHolderOwner) && sc.drwaDirectHolderOwner.SelectOriginal(tx)
}

// ExecuteDRWADirectHolderOriginal goes through precisely the existing V2
// builtin payment, post-payment snapshot, result, fee and failure processing.
func (sc *scProcessor) ExecuteDRWADirectHolderOriginal(tx *transaction.Transaction, sender, destination state.UserAccountHandler,
	auth *nativeTx.LeaseOriginalAuthentication) (vmcommon.ReturnCode, error) {
	// Missing native source authorization is a dependency failure, not a
	// holder-policy refusal after payment. Require the original owner's
	// observation before entering the native charge/nonce journal.
	if check.IfNil(sc.drwaDirectHolderOwner) || tx == nil || auth == nil ||
		check.IfNil(sender) || !bytes.Equal(sender.AddressBytes(), tx.SndAddr) ||
		!auth.NativeSourceAuthorization().MatchesOriginal(tx, sc.shardCoordinator.SelfId()) {
		return vmcommon.ExecutionFailed, vm.DRWAConfigFault("invariant: ExecuteDRWADirectHolderOriginal")
	}
	return sc.doExecuteBuiltInFunction(tx, sender, destination, auth)
}

// ExecuteDRWANativeDestinationOriginal preserves the original processor's
// receiver boundary. An incoming regulated original without the canonical
// source effect is an execution dependency, not a business-denied value
// eligible for an ordinary native refund.
func (sc *scProcessor) ExecuteDRWANativeDestinationOriginal(tx *transaction.Transaction, destination state.UserAccountHandler,
	originalHash []byte) (vmcommon.ReturnCode, error) {
	return sc.executeDRWANativeDestinationOriginal(tx, destination, originalHash, 0)
}

// ExecuteDRWANativeDestinationOriginalWithReservation is the selected
// original transaction processor's existing native incoming path, with the
// actual preprocessor reservation. Recompute using the identical native gas
// owner (not a caller-selected new bound); absence or disagreement denies.
func (sc *scProcessor) ExecuteDRWANativeDestinationOriginalWithReservation(tx *transaction.Transaction,
	destination state.UserAccountHandler, originalHash []byte, reserved uint64) (vmcommon.ReturnCode, error) {
	if err := sc.verifyNativeDestinationReservation(tx, originalHash, reserved); err != nil {
		return vmcommon.ExecutionFailed, err
	}
	return sc.executeDRWANativeDestinationOriginal(tx, destination, originalHash, reserved)
}

func (sc *scProcessor) executeDRWANativeDestinationOriginal(tx *transaction.Transaction,
	destination state.UserAccountHandler, originalHash []byte, reserved uint64) (vmcommon.ReturnCode, error) {
	if check.IfNil(sc.drwaDirectHolderOwner) || tx == nil || check.IfNil(destination) ||
		!bytes.Equal(destination.AddressBytes(), tx.RcvAddr) ||
		sc.shardCoordinator.ComputeId(tx.SndAddr) == sc.shardCoordinator.SelfId() ||
		sc.shardCoordinator.ComputeId(tx.RcvAddr) != sc.shardCoordinator.SelfId() {
		return vmcommon.ExecutionFailed, vm.DRWAConfigFault("invariant: executeDRWANativeDestinationOriginal")
	}
	// Reuse the existing native original VM input builder without entering
	// the source payment/nonce prelude. Its original gas provision is not a
	// recipient reservation or terminal settlement authority.
	input, err := sc.createVMCallInput(tx, originalHash, true)
	if err != nil {
		return vmcommon.ExecutionFailed, vm.DRWAConfigFault("invariant: executeDRWANativeDestinationOriginal", err)
	}
	owner, installed := sc.drwaDirectHolderOwner.(nativeDestinationSettlementExecutor)
	if !installed || reserved == 0 {
		if err = sc.drwaDirectHolderOwner.CheckDestinationOriginal(tx, originalHash, input); err != nil {
			return vmcommon.ExecutionFailed, err
		}
		return vmcommon.ExecutionFailed, vm.DRWAConfigFault("executeDRWANativeDestinationOriginal")
	}
	return sc.executeNativeDestinationSettlement(owner, tx, originalHash, input, reserved)
}

func (sc *scProcessor) resolveDRWADirectHolderOriginal(tx data.TransactionHandler, input *vmcommon.ContractCallInput,
	auth []*nativeTx.LeaseOriginalAuthentication) (*vmcommon.VMOutput, error) {
	original, ok := tx.(*transaction.Transaction)
	if !ok || len(auth) != 1 || auth[0] == nil || check.IfNil(sc.drwaDirectHolderOwner) {
		return nil, vm.DRWAConfigFault("invariant: resolveDRWADirectHolderOriginal")
	}
	if input == nil {
		return nil, vm.DRWAConfigFault("invariant: resolveDRWADirectHolderOriginal")
	}
	var counterErr error
	if input.Function == "DRWASupplyChange" {
		counters, ok := sc.blockChainHook.(interface {
			CheckDRWAInitialSupplyBuiltinCounters(*vmcommon.ContractCallInput) error
		})
		if !ok {
			return nil, vm.DRWAConfigFault("resolveDRWADirectHolderOriginal")
		}
		counterErr = counters.CheckDRWAInitialSupplyBuiltinCounters(input)
	} else {
		counters, ok := sc.blockChainHook.(interface {
			CheckDRWADirectHolderBuiltinCounters(*vmcommon.ContractCallInput) error
		})
		if !ok {
			return nil, vm.DRWAConfigFault("resolveDRWADirectHolderOriginal")
		}
		counterErr = counters.CheckDRWADirectHolderBuiltinCounters(input)
	}
	if err := counterErr; err != nil {
		if errors.Is(err, vm.ErrDRWAExecution) {
			return nil, err
		}
		return &vmcommon.VMOutput{ReturnCode: vmcommon.UserError, ReturnMessage: "DRWA native operation refused"}, nil
	}
	out, err := sc.drwaDirectHolderOwner.ExecuteOriginal(original, auth[0], input)
	if err == nil {
		return out, nil
	}
	if errors.Is(err, vm.ErrDRWADirectHolderRefused) {
		// An included valid original that the policy refuses has no regulated
		// output. Existing native error processing charges the original payer,
		// retains its nonce and publishes the ordinary failure outcome.
		return &vmcommon.VMOutput{ReturnCode: vmcommon.UserError, ReturnMessage: "DRWA native operation refused"}, nil
	}
	// Never conceal an unknown native store or rollback error as refusal.
	return nil, err
}

// localPlainDRWAOriginal selects only the already authenticated local direct
// FT and origin-only issuance completion. It does not grant route admission.
func (sc *scProcessor) localPlainDRWAOriginal(tx data.TransactionHandler, input *vmcommon.ContractCallInput, auth []*nativeTx.LeaseOriginalAuthentication) bool {
	original, ok := tx.(*transaction.Transaction)
	return ok && original != nil && len(auth) == 1 && auth[0] != nil && !auth[0].Relayed() && input != nil &&
		(input.Function == core.BuiltInFunctionESDTTransfer || input.Function == "DRWASupplyChange") &&
		sc.isSelfShard(original.SndAddr) && sc.isSelfShard(original.RcvAddr)
}

// verifyLocalDRWAOriginalCompletion observes the existing native refund and
// its actual account readback before the existing finishSCExecution publishes
// results and fees. It does not charge, refund, forward or claim finality.
func (sc *scProcessor) verifyLocalDRWAOriginalCompletion(tx data.TransactionHandler, hash []byte, output *vmcommon.VMOutput,
	results []data.TransactionHandler, previousBalance *big.Int, auth *nativeTx.LeaseOriginalAuthentication) error {
	original, ok := tx.(*transaction.Transaction)
	if !ok || original == nil || auth == nil {
		return vm.DRWAConfigFault("invariant: verifyLocalDRWAOriginalCompletion")
	}
	facts := auth.NativeSourceAuthorization().Snapshot()
	if facts.Relayed || len(facts.OriginalHash) == 0 || !bytes.Equal(facts.OriginalHash, hash) ||
		!bytes.Equal(facts.FeePayer, original.SndAddr) || !bytes.Equal(facts.Sender, original.SndAddr) ||
		facts.SourceShard != sc.shardCoordinator.SelfId() {
		return vm.DRWAConfigFault("invariant: verifyLocalDRWAOriginalCompletion")
	}
	return sc.verifyNativeLocalRefund(original, hash, output, results, previousBalance)
}

// verifyNativeLocalRefund is a readback of the actual existing native refund
// operation; it neither authenticates a route nor decides an outcome.
func (sc *scProcessor) verifyNativeLocalRefund(original *transaction.Transaction, hash []byte, output *vmcommon.VMOutput,
	results []data.TransactionHandler, previousBalance *big.Int) error {
	if original == nil || previousBalance == nil || output == nil || output.ReturnCode != vmcommon.Ok ||
		output.GasRemaining > original.GasLimit || len(results) != 1 {
		return vm.DRWAConfigFault("invariant: verifyNativeLocalRefund")
	}
	refund, ok := results[0].(*smartContractResult.SmartContractResult)
	want := sc.economicsFee.ComputeFeeForProcessing(original, output.GasRemaining)
	if !ok || refund == nil || want == nil || want.Sign() < 0 || refund.Value == nil || refund.Value.Cmp(want) != 0 ||
		!bytes.Equal(refund.SndAddr, original.RcvAddr) || !bytes.Equal(refund.RcvAddr, original.SndAddr) ||
		!bytes.Equal(refund.OriginalTxHash, hash) || !bytes.Equal(refund.PrevTxHash, hash) ||
		refund.CallType != vmData.DirectCall || refund.GasLimit != 0 || refund.GasPrice != original.GasPrice ||
		refund.Nonce != original.Nonce+1 {
		return vm.DRWAConfigFault("invariant: verifyNativeLocalRefund")
	}
	account, err := sc.accounts.GetExistingAccount(original.SndAddr)
	if err != nil {
		return vm.DRWALocalRecordFault("store: verifyNativeLocalRefund", err)
	}
	user, ok := account.(state.UserAccountHandler)
	if !ok || check.IfNil(user) || !bytes.Equal(user.AddressBytes(), original.SndAddr) || user.GetBalance() == nil ||
		user.GetBalance().Cmp(new(big.Int).Add(previousBalance, want)) != 0 {
		return vm.DRWAContextChanged(nil)
	}
	return nil
}
