package transaction

import (
	"bytes"
	"slices"

	"github.com/multiversx/mx-chain-core-go/core"
	"github.com/multiversx/mx-chain-core-go/core/check"
	nativeTx "github.com/multiversx/mx-chain-core-go/data/transaction"
	"github.com/multiversx/mx-chain-core-go/data/vm"
	"github.com/multiversx/mx-chain-go/common"
	"github.com/multiversx/mx-chain-go/process"
	"github.com/multiversx/mx-chain-go/state"
	vmcommon "github.com/multiversx/mx-chain-vm-common-go"
)

// CheckDRWADirectHolderPrelude is the read-only state part of the private
// direct-holder route's original native validation. It must run before
// prepareExecution charges fees or increments the nonce, inside the owning
// journal, in addition to the original signature and DRWA policy checks.
// It neither charges a fee nor grants a capability to execute a transfer.
func (txProc *txProcessor) CheckDRWADirectHolderPrelude(store *state.AccountsDB, tx *nativeTx.Transaction, input *vmcommon.ContractCallInput) error {
	if txProc == nil || store == nil || txProc.accounts != store || tx == nil || input == nil {
		return process.ErrTransactionNotExecutable
	}
	if tx.Value == nil || tx.Value.Sign() != 0 || input.CallValue == nil || input.CallValue.Sign() != 0 ||
		input.Function != core.BuiltInFunctionESDTTransfer || len(input.Arguments) != 2 ||
		input.CallType != vm.DirectCall || input.AsyncArguments != nil || input.ReturnCallAfterError || input.AllowInitFunction ||
		len(input.ESDTTransfers) != 0 || input.GasLocked != 0 || len(input.RelayerAddr) != 0 ||
		len(tx.RelayerAddr) != 0 || len(tx.RelayerSignature) != 0 ||
		input.GasPrice != tx.GasPrice || !bytes.Equal(input.CallerAddr, tx.SndAddr) || !bytes.Equal(input.RecipientAddr, tx.RcvAddr) ||
		!bytes.Equal(input.TxGuardian, tx.GuardianAddr) ||
		(len(input.OriginalCallerAddr) != 0 && !bytes.Equal(input.OriginalCallerAddr, tx.SndAddr)) {
		return process.ErrTransactionNotExecutable
	}
	shard := txProc.shardCoordinator.SelfId()
	for _, address := range [][]byte{tx.SndAddr, tx.RcvAddr} {
		if len(address) != txProc.pubkeyConv.Len() || core.IsSmartContractAddress(address) || core.IsSystemAccountAddress(address) ||
			shard == core.MetachainShardId || txProc.shardCoordinator.ComputeId(address) != shard {
			return process.ErrTransactionNotExecutable
		}
	}
	// Reuse the actual shard owner's parser, transaction type and native gas
	// calculation. No alternate fee algorithm or untrusted gas value.
	function, args, err := txProc.argsParser.ParseCallData(string(tx.Data))
	if err != nil || function != input.Function || !slices.EqualFunc(args, input.Arguments, bytes.Equal) {
		return process.ErrTransactionNotExecutable
	}
	srcType, _, relayed := txProc.txTypeHandler.ComputeTransactionType(tx)
	if relayed || srcType != process.BuiltInFunctionCall || !txProc.enableEpochsHandler.IsFlagEnabled(common.BuiltInFunctionsFlag) {
		return process.ErrTransactionNotExecutable
	}
	hash, err := core.CalculateHash(txProc.marshalizer, txProc.hasher, tx)
	if err != nil {
		return err
	}
	if !bytes.Equal(input.CurrentTxHash, hash) || !bytes.Equal(input.OriginalTxHash, hash) || !bytes.Equal(input.PrevTxHash, hash) {
		return process.ErrTransactionNotExecutable
	}
	baseGas := txProc.economicsFee.ComputeGasLimit(tx)
	if baseGas > tx.GasLimit || tx.GasLimit-baseGas != input.GasProvided {
		return process.ErrInvalidVMInputGasComputation
	}
	// Both admitted EOA holders must already exist. Unlike the general
	// native account loader, this read-only prelude cannot create an account.
	sender, err := directHolderStateAccount(store, tx.SndAddr)
	if err != nil {
		return err
	}
	recipient := sender
	if !bytes.Equal(tx.SndAddr, tx.RcvAddr) {
		recipient, err = directHolderStateAccount(store, tx.RcvAddr)
		if err != nil {
			return err
		}
	}
	return txProc.checkTxValues(tx, sender, recipient, false)
}

func directHolderStateAccount(store *state.AccountsDB, address []byte) (state.UserAccountHandler, error) {
	account, err := store.GetExistingAccount(address)
	if err != nil {
		return nil, err
	}
	user, ok := account.(state.UserAccountHandler)
	if !ok || check.IfNil(user) || !bytes.Equal(user.AddressBytes(), address) || len(user.GetCodeHash()) != 0 {
		return nil, process.ErrTransactionNotExecutable
	}
	return user, nil
}
