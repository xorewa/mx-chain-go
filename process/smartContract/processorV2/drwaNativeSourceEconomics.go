package processorV2

import (
	"bytes"
	"encoding/hex"
	"math/big"

	"github.com/multiversx/mx-chain-core-go/core"
	"github.com/multiversx/mx-chain-core-go/data"
	"github.com/multiversx/mx-chain-core-go/data/smartContractResult"
	nativeTx "github.com/multiversx/mx-chain-core-go/data/transaction"
	vmdata "github.com/multiversx/mx-chain-core-go/data/vm"
	nativeValidation "github.com/multiversx/mx-chain-go/process/transaction"
	"github.com/multiversx/mx-chain-go/vm"
	vmcommon "github.com/multiversx/mx-chain-vm-common-go"
)

// The classified source original has prepaid its whole native fee, but its
// one retained leg is not a source fee and is not an unused-gas refund. The
// destination and source-result owners account it when they consume it. This
// path is entered only with the native lease authentication, after the DRWA
// source writer's successful debit and protected-record commit in the same
// original journal. Ordinary built-ins keep the original V2 finish path.
type nativeDirectFTSourceEconomicOwner interface {
	NativeDirectFTSourceRetainedGas(*nativeTx.Transaction, *nativeValidation.NativeOriginalSourceAuthorization,
		*vmcommon.VMOutput) (uint64, error)
	NativeDirectFTSourceEnvelope(*nativeTx.Transaction, *nativeValidation.NativeOriginalSourceAuthorization) ([]byte, error)
	MarkNativeDirectFTSourceFeePaid(*nativeTx.Transaction, *nativeValidation.NativeOriginalSourceAuthorization,
		*vmcommon.VMOutput, uint64, []byte) error
}

func (sc *scProcessor) finishNativeDirectFTSource(tx data.TransactionHandler, hash []byte,
	input *vmcommon.ContractCallInput, output *vmcommon.VMOutput,
	auth *nativeValidation.LeaseOriginalAuthentication, builtInGas uint64) (vmcommon.ReturnCode, error) {
	original, ok := tx.(*nativeTx.Transaction)
	owner, ownerOK := sc.drwaDirectHolderOwner.(nativeDirectFTSourceEconomicOwner)
	if !ok || !ownerOK || original == nil || owner == nil || auth == nil || input == nil || output == nil ||
		input.Function != core.BuiltInFunctionESDTTransfer || input.CallType != vmdata.DirectCall ||
		input.GasLocked != 0 || output.ReturnCode != vmcommon.Ok || len(output.OutputAccounts) != 0 ||
		len(output.DeletedAccounts) != 0 || !bytes.Equal(input.CurrentTxHash, hash) ||
		!sc.isSelfShard(original.SndAddr) || sc.isSelfShard(original.RcvAddr) {
		return vmcommon.ExecutionFailed, vm.DRWAConfigFault("invariant: finishNativeDirectFTSource")
	}
	leg, err := owner.NativeDirectFTSourceRetainedGas(original, auth.NativeSourceAuthorization(), output)
	if err != nil {
		return vmcommon.ExecutionFailed, vm.DRWAKeepClass(err, err)
	}
	if leg == 0 || leg >= original.GasLimit || output.GasRemaining != leg {
		return vmcommon.ExecutionFailed, vm.DRWAContextChanged(nil)
	}
	// V2's existing fee formula is evaluated against the source's *actual*
	// paid work. The protected leg is kept out of the fee accumulator, while
	// the source receipt remains pending for a canonical terminal result.
	accounted := *output
	accounted.GasRemaining = leg
	fee, developer := sc.computeTotalConsumedFeeAndDevRwd(original, &accounted, builtInGas)
	prepaid := sc.economicsFee.ComputeTxFee(original)
	retained := sc.economicsFee.ComputeFeeForProcessing(original, leg)
	if fee == nil || developer == nil || prepaid == nil || retained == nil || fee.Sign() < 0 ||
		retained.Sign() <= 0 || new(big.Int).Add(new(big.Int).Set(fee), retained).Cmp(prepaid) != 0 {
		return vmcommon.ExecutionFailed, vm.DRWAConfigFault("invariant: finishNativeDirectFTSource")
	}
	envelopeBytes, err := owner.NativeDirectFTSourceEnvelope(original, auth.NativeSourceAuthorization())
	if err != nil {
		return vmcommon.ExecutionFailed, err
	}
	envelope := nativeDirectFTSourceResult(original, hash, envelopeBytes, leg)
	if err = envelope.CheckIntegrity(); err != nil {
		return vmcommon.ExecutionFailed, vm.DRWAConfigFault("native direct FT envelope integrity", err)
	}
	var envelopeHash []byte
	envelopeHash, err = core.CalculateHash(sc.marshalizer, sc.hasher, envelope)
	if err != nil {
		return vmcommon.ExecutionFailed, vm.DRWAConfigFault("native direct FT envelope hash", err)
	}
	if err = sc.updateDeveloperRewards(original, &accounted, builtInGas); err != nil {
		return vmcommon.ExecutionFailed, err
	}
	if logErr := sc.txLogsProcessor.SaveLog(hash, original, accounted.Logs); logErr != nil {
		log.Debug("DRWA source SaveLog()", "error", logErr.Error())
	}
	if err = owner.MarkNativeDirectFTSourceFeePaid(original, auth.NativeSourceAuthorization(), output, leg, envelopeHash); err != nil {
		return vmcommon.ExecutionFailed, err
	}
	if err = sc.scrForwarder.AddIntermediateTransactions([]data.TransactionHandler{envelope}, hash); err != nil {
		return vmcommon.ExecutionFailed, vm.DRWAConfigFault("native direct FT envelope forwarder", err)
	}
	sc.txFeeHandler.ProcessTransactionFee(fee, developer, hash)
	sc.gasHandler.SetGasRefunded(0, hash)
	sc.vmOutputCacher.Put(hash, &accounted, 0)
	return vmcommon.Ok, nil
}

func nativeDirectFTSourceResult(original *nativeTx.Transaction, hash, envelopeBytes []byte, leg uint64) *smartContractResult.SmartContractResult {
	envelope := createBaseSCR(&vmcommon.OutputAccount{Address: bytes.Clone(original.RcvAddr)}, original, bytes.Clone(hash), 0)
	envelope.SndAddr = bytes.Clone(original.SndAddr)
	envelope.OriginalSender = bytes.Clone(original.SndAddr)
	envelope.GasLimit = leg
	envelope.Data = append([]byte("DRWARegulatedValueEnvelope@"), []byte(hex.EncodeToString(envelopeBytes))...)
	return envelope
}
