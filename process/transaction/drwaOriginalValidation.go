package transaction

import (
	"bytes"
	"errors"
	"fmt"

	"github.com/multiversx/mx-chain-core-go/core/check"
	nativeTx "github.com/multiversx/mx-chain-core-go/data/transaction"
	"github.com/multiversx/mx-chain-go/common"
	"github.com/multiversx/mx-chain-go/process"
	"github.com/multiversx/mx-chain-go/state"
	"github.com/multiversx/mx-chain-go/vm"
	vmcommon "github.com/multiversx/mx-chain-vm-common-go"
)

// The existing selected smart-contract processor owns both the narrow
// route selection and the native built-in execution. Selecting a route
// is not authority and cannot be substituted for the original checks.
type drwaOriginalSelector interface {
	SelectDRWADirectHolderOriginal(*nativeTx.Transaction) bool
}

type drwaOriginalExecutor interface {
	ExecuteDRWADirectHolderOriginal(*nativeTx.Transaction, state.UserAccountHandler, state.UserAccountHandler, *LeaseOriginalAuthentication) (vmcommon.ReturnCode, error)
}

// A holder decision is a distinct named operation on the existing native
// original owner, not an extension of the value-route selector.
type drwaHolderDecisionOriginalSelector interface {
	SelectDRWAHolderDecisionOriginal(*nativeTx.Transaction) bool
}

type drwaHolderDecisionOriginalExecutor interface {
	ExecuteDRWAHolderDecisionOriginal(*nativeTx.Transaction, state.UserAccountHandler, state.UserAccountHandler, *LeaseOriginalAuthentication) (vmcommon.ReturnCode, error)
}

// Only the reviewed direct same-shard holder-decision original can reach
// its native terminal owner; other selected shapes stay closed. This is
// after the unchanged original checkTxValues/relay validation.
func (txProc *txProcessor) processDRWAHolderDecisionOriginal(tx *nativeTx.Transaction, hash []byte,
	txType process.TransactionType, relayed bool, sender, destination state.UserAccountHandler) (vmcommon.ReturnCode, error) {
	if tx == nil || relayed || check.IfNil(sender) || check.IfNil(destination) ||
		!bytes.Equal(sender.AddressBytes(), tx.SndAddr) || !bytes.Equal(destination.AddressBytes(), tx.RcvAddr) ||
		txProc.shardCoordinator.ComputeId(tx.SndAddr) != txProc.shardCoordinator.SelfId() ||
		txProc.shardCoordinator.ComputeId(tx.RcvAddr) != txProc.shardCoordinator.SelfId() {
		return vmcommon.ExecutionFailed, vm.DRWAConfigFault("invariant: processDRWAHolderDecisionOriginal")
	}
	owner, ok := txProc.scProcessor.(drwaHolderDecisionOriginalExecutor)
	if !ok {
		return vmcommon.ExecutionFailed, vm.DRWAConfigFault("processDRWAHolderDecisionOriginal")
	}
	auth, err := txProc.authenticateDRWANativeOriginal(tx, hash, txType, relayed)
	if err != nil {
		if errors.Is(err, ErrLeaseOriginalNotAuthenticated) {
			return vmcommon.UserError, fmt.Errorf("%w: %w", process.ErrTransactionNotExecutable, err)
		}
		return vmcommon.ExecutionFailed, err
	}
	if auth.Guarded() || auth.Relayed() {
		return vmcommon.ExecutionFailed, vm.DRWAConfigFault("invariant: processDRWAHolderDecisionOriginal")
	}
	return owner.ExecuteDRWAHolderDecisionOriginal(tx, sender, destination, auth)
}

// A destination-only original cannot use this shard's epoch or account
// state as the source guardian/relay decision. The actual destination
// value owner must bind the exact original to its authoritative source
// inclusion and application evidence. The native caller supplies only
// the original and the local destination; no source approval is invented.
type drwaOriginalDestinationExecutor interface {
	ExecuteDRWANativeDestinationOriginal(*nativeTx.Transaction, state.UserAccountHandler, []byte) (vmcommon.ReturnCode, error)
}

// Native block reservation is an operation-local observation passed by the
// original preprocessor, never a transaction field or canonical proof.
type nativeDestinationReservation struct {
	hash                []byte
	source, destination uint32
	gas                 uint64
}

type drwaOriginalReservedDestinationExecutor interface {
	ExecuteDRWANativeDestinationOriginalWithReservation(*nativeTx.Transaction, state.UserAccountHandler, []byte, uint64) (vmcommon.ReturnCode, error)
}

// processDRWAOriginal is reached in the original shard processor's built-in
// branch after the unchanged native state and relay checks. It never falls
// back once the installed owner selects this original. The executor owns
// the existing payment, refund, nonce and native journal; no second charge
// or application callback is established here.
func (txProc *txProcessor) processDRWAOriginal(tx *nativeTx.Transaction, txHash []byte, txType process.TransactionType, isRelayedV3 bool,
	sender, destination state.UserAccountHandler, reservation *nativeDestinationReservation) (vmcommon.ReturnCode, error) {
	if tx == nil {
		return vmcommon.ExecutionFailed, vm.DRWAConfigFault("invariant: processDRWAOriginal")
	}
	self := txProc.shardCoordinator.SelfId()
	if txProc.shardCoordinator.ComputeId(tx.SndAddr) != self {
		return txProc.processDRWADestinationOriginal(tx, txHash, sender, destination, reservation)
	}
	if check.IfNil(sender) || !bytes.Equal(sender.AddressBytes(), tx.SndAddr) {
		return vmcommon.ExecutionFailed, vm.DRWAConfigFault("invariant: processDRWAOriginal")
	}
	executor, ok := txProc.scProcessor.(drwaOriginalExecutor)
	if !ok {
		return vmcommon.ExecutionFailed, vm.DRWAConfigFault("processDRWAOriginal")
	}
	auth, err := txProc.authenticateDRWANativeOriginal(tx, txHash, txType, isRelayedV3)
	if err != nil {
		if errors.Is(err, ErrLeaseOriginalNotAuthenticated) {
			return vmcommon.UserError, fmt.Errorf("%w: %w", process.ErrTransactionNotExecutable, err)
		}
		return vmcommon.ExecutionFailed, err
	}
	return executor.ExecuteDRWADirectHolderOriginal(tx, sender, destination, auth)
}

// The original native destination path has no local source account, so
// neither its guardian state nor its source fee/nonce is re-evaluated here.
// It remains closed until the owning value consumer is actually installed.
func (txProc *txProcessor) processDRWADestinationOriginal(tx *nativeTx.Transaction, txHash []byte,
	sender, destination state.UserAccountHandler, reservation *nativeDestinationReservation) (vmcommon.ReturnCode, error) {
	if !check.IfNil(sender) || check.IfNil(destination) ||
		txProc.shardCoordinator.ComputeId(tx.RcvAddr) != txProc.shardCoordinator.SelfId() {
		return vmcommon.ExecutionFailed, vm.DRWAConfigFault("invariant: processDRWADestinationOriginal")
	}
	if reservation != nil {
		if !bytes.Equal(reservation.hash, txHash) || reservation.gas == 0 ||
			reservation.source != txProc.shardCoordinator.ComputeId(tx.SndAddr) ||
			reservation.destination != txProc.shardCoordinator.SelfId() ||
			reservation.source == reservation.destination {
			return vmcommon.ExecutionFailed, vm.DRWAConfigFault("invariant: processDRWADestinationOriginal")
		}
		owner, ok := txProc.scProcessor.(drwaOriginalReservedDestinationExecutor)
		if !ok {
			return vmcommon.ExecutionFailed, vm.DRWAConfigFault("processDRWADestinationOriginal")
		}
		return owner.ExecuteDRWANativeDestinationOriginalWithReservation(tx, destination, bytes.Clone(txHash), reservation.gas)
	}
	executor, ok := txProc.scProcessor.(drwaOriginalDestinationExecutor)
	if !ok {
		return vmcommon.ExecutionFailed, vm.DRWAConfigFault("processDRWADestinationOriginal")
	}
	return executor.ExecuteDRWANativeDestinationOriginal(tx, destination, bytes.Clone(txHash))
}

// bindDRWAOriginalSource retains the native interception providers at
// construction, not from a transaction or a route callback. The native
// source and processor must agree on their shared dependencies. The
// interceptor has its own argument parser instance; the shard owner's
// existing parser still decides the transaction's execution type.
func (txProc *txProcessor) bindDRWAOriginalSource(source *NativeValidationSource) error {
	if source == nil {
		return nil // existing ordinary processor
	}
	if err := source.CheckCompleteForLeaseAuthentication(); err != nil {
		return err
	}
	pairs := [][2]any{
		{source.ProtoMarshalizer, txProc.marshalizer},
		{source.SignMarshalizer, txProc.signMarshalizer},
		{source.Hasher, txProc.hasher},
		{source.Converter, txProc.pubkeyConv},
		{source.VersionChecker, txProc.txVersionChecker},
		{source.Coordinator, txProc.shardCoordinator},
		{source.FeeHandler, txProc.economicsFee},
		{source.EnableEpochsHandler, txProc.enableEpochsHandler},
	}
	for _, pair := range pairs {
		if !sameNativeValidationDependency(pair[0], pair[1]) {
			return ErrLeaseOriginalSourceIncomplete
		}
	}
	retained := *source
	txProc.drwaOriginalSource = &retained
	return nil
}

// authenticateDRWANativeOriginal is for the shard owner's selected original
// value-route call, after its native checkTxValues and (where applicable)
// verifyRelayedTxV3 have succeeded. Neither function is repeated or replaced
// here. The older relay envelopes retain their native inner-transaction
// owner and must not be supplied as holder originals to this handoff.
// The returned observation binds signatures to the native original hash and
// relay classification; it is not holder authority, an execution permission,
// or a fee/nonce receipt. The ordinary path has no need to call it.
func (txProc *txProcessor) authenticateDRWANativeOriginal(tx *nativeTx.Transaction, txHash []byte, txType process.TransactionType, isRelayedV3 bool) (*LeaseOriginalAuthentication, error) {
	if txProc == nil || txProc.drwaOriginalSource == nil {
		return nil, ErrLeaseOriginalSourceIncomplete
	}
	if tx == nil || txType == process.RelayedTx || txType == process.RelayedTxV2 ||
		len(txHash) != txProc.hasher.Size() {
		return nil, ErrLeaseOriginalNotAuthenticated
	}
	source := *txProc.drwaOriginalSource
	source.EnableSignedTxWithHash = txProc.enableEpochsHandler.IsFlagEnabled(common.TransactionSignedWithTxHashFlag)
	auth, err := AuthenticateLeaseOriginal(source, tx)
	if err != nil {
		return nil, err
	}
	if auth == nil || !bytes.Equal(auth.Hash(), txHash) || auth.Relayed() != isRelayedV3 {
		return nil, ErrLeaseOriginalNotAuthenticated
	}
	// Unlike generic signature authentication, this original has passed
	// the existing local source account and relay validation in ProcessTransaction.
	// Retain the exact source classification for the actual effect owner, never
	// for an unproved destination, caller-provided receipt or fee claim.
	if err = auth.bindNativeSource(tx, txProc.shardCoordinator.SelfId(), source); err != nil {
		return nil, err
	}
	return auth, nil
}
