package processorV2

import (
	"bytes"
	"errors"
	"math"
	"math/big"

	"github.com/multiversx/mx-chain-core-go/core"
	"github.com/multiversx/mx-chain-core-go/core/check"
	"github.com/multiversx/mx-chain-core-go/data"
	"github.com/multiversx/mx-chain-core-go/data/smartContractResult"
	"github.com/multiversx/mx-chain-core-go/data/transaction"
	vmData "github.com/multiversx/mx-chain-core-go/data/vm"
	"github.com/multiversx/mx-chain-go/vm"
	vmcommon "github.com/multiversx/mx-chain-vm-common-go"
)

// nativeDestinationSettlementExecutor is implemented only by the actual
// installed original recipient application. It owns canonical source effect,
// current recipient, resource and rollback checks; the two callbacks are its
// sole V2 native construction/publication owner. The publication callback
// requires the independently verified destination allocation and source epoch; it is not an admission
// supplied by the original transaction.
type nativeDestinationSettlementExecutor interface {
	ExecuteDestinationSettlement(*transaction.Transaction, []byte, *vmcommon.ContractCallInput, uint64,
		func(*vmcommon.VMOutput, uint64) (*smartContractResult.SmartContractResult, error),
		func(*vmcommon.VMOutput, *smartContractResult.SmartContractResult, uint64, uint32) error) (*vmcommon.VMOutput, error)
}

func (sc *scProcessor) executeNativeDestinationSettlement(owner nativeDestinationSettlementExecutor,
	tx *transaction.Transaction, originalHash []byte, input *vmcommon.ContractCallInput, reserved uint64) (vmcommon.ReturnCode, error) {
	var built, published *vmcommon.VMOutput
	var baselineRaw []byte
	out, err := owner.ExecuteDestinationSettlement(tx, originalHash, input, reserved,
		func(output *vmcommon.VMOutput, gas uint64) (*smartContractResult.SmartContractResult, error) {
			if built != nil || published != nil {
				return nil, vm.DRWAConfigFault("invariant: executeNativeDestinationSettlement")
			}
			baseline, e := sc.nativeDestinationSettlementBaseline(tx, originalHash, output, gas)
			if e != nil {
				return nil, e
			}
			baselineRaw, e = sc.marshalizer.Marshal(baseline)
			if e != nil {
				return nil, e
			}
			baselineRaw = bytes.Clone(baselineRaw)
			built = output
			return baseline, nil
		}, func(output *vmcommon.VMOutput, result *smartContractResult.SmartContractResult,
			destinationGas uint64, sourceEpoch uint32) error {
			if built == nil || output != built || published != nil || len(baselineRaw) == 0 {
				return vm.DRWAConfigFault("invariant: executeNativeDestinationSettlement")
			}
			// Independent protected resource verification has run. It cannot
			// turn this original's unused work into a native refund/penalty.
			if destinationGas > reserved {
				return vm.DRWAConfigFault("invariant: executeNativeDestinationSettlement")
			}
			if e := sc.verifyNativeDestinationReservation(tx, originalHash, reserved); e != nil {
				return e
			}
			if e := sc.publishNativeDestinationSettlement(tx, originalHash, output, baselineRaw, result, destinationGas, sourceEpoch); e != nil {
				return e
			}
			published = output
			return nil
		})
	if err != nil {
		var denied nativeDestinationFailure
		if errors.As(err, &denied) && denied.IsNativeDirectFTDestinationFailure() {
			return sc.executeNativeDestinationReturn(owner, tx, originalHash, input, reserved, denied)
		}
		return vmcommon.ExecutionFailed, vm.DRWAKeepClass(err, err)
	}
	if out == nil || out != published || out.ReturnCode != vmcommon.Ok {
		return vmcommon.ExecutionFailed, vm.DRWAConfigFault("invariant: executeNativeDestinationSettlement")
	}
	return vmcommon.Ok, nil
}

// nativeDestinationSettlementBaseline uses the existing native result
// constructor, the original transaction identity and a real successful
// destination VMOutput. The independently admitted continuation supplies the
// gas; the constructor never derives resource authority from the original
// limit. Data is attached by the exclusive DRWA effect/result owner.
func (sc *scProcessor) nativeDestinationSettlementBaseline(tx *transaction.Transaction, hash []byte,
	output *vmcommon.VMOutput, resultGas uint64) (*smartContractResult.SmartContractResult, error) {
	if tx == nil || len(hash) != sc.hasher.Size() || tx.Value == nil || tx.Value.Sign() != 0 ||
		tx.Nonce == math.MaxUint64 || len(tx.GuardianAddr) != 0 || len(tx.GuardianSignature) != 0 || len(tx.RelayerAddr) != 0 || len(tx.RelayerSignature) != 0 ||
		output == nil || output.ReturnCode != vmcommon.Ok || len(output.OutputAccounts) != 0 ||
		len(output.DeletedAccounts) != 0 || resultGas == 0 || resultGas > tx.GasLimit ||
		!sc.isSelfShard(tx.RcvAddr) || sc.isSelfShard(tx.SndAddr) {
		return nil, vm.DRWAConfigFault("invariant: nativeDestinationSettlementBaseline")
	}
	actual, err := core.CalculateHash(sc.marshalizer, sc.hasher, tx)
	if err != nil {
		return nil, vm.DRWAKeepClass(err, err)
	}
	if !bytes.Equal(actual, hash) {
		return nil, vm.DRWAConfigFault("invariant: nativeDestinationSettlementBaseline")
	}
	result := createBaseSCR(&vmcommon.OutputAccount{Address: bytes.Clone(tx.SndAddr), Nonce: tx.Nonce},
		tx, bytes.Clone(hash), 1)
	result.GasLimit = resultGas
	result.ReturnMessage = []byte(output.ReturnMessage)
	return result, nil
}

// publishNativeDestinationSettlement is called once, as the final publication
// action in the native recipient rollback. The independently verified resource
// owner must account for any retained continuation; unused local execution
// gas is not a refund. This success leg does not issue a gas-only refund.
// The fee is the actual admitted destination work at the authenticated source
// epoch, not the original full gas provision. The V2 owner uses
// its existing fee, result, log and output owners and no account payment.
func (sc *scProcessor) publishNativeDestinationSettlement(tx *transaction.Transaction, hash []byte,
	output *vmcommon.VMOutput, baselineRaw []byte, result *smartContractResult.SmartContractResult, destinationGas uint64,
	sourceEpoch uint32) error {
	baseline := &smartContractResult.SmartContractResult{}
	if err := sc.marshalizer.Unmarshal(baseline, baselineRaw); err != nil {
		return vm.DRWAConfigFault("invariant: publishNativeDestinationSettlement")
	}
	if tx == nil || output == nil || output.ReturnCode != vmcommon.Ok ||
		result == nil || destinationGas == 0 || destinationGas > tx.GasLimit ||
		output.GasRemaining != 0 || (output.GasRefund != nil && output.GasRefund.Sign() != 0) ||
		result.Value == nil || result.Value.Sign() != 0 || !bytes.Equal(result.OriginalTxHash, hash) ||
		!bytes.Equal(result.PrevTxHash, hash) || !bytes.Equal(result.SndAddr, tx.RcvAddr) ||
		!bytes.Equal(result.RcvAddr, tx.SndAddr) || result.CallType != vmData.DirectCall ||
		!bytes.Equal(result.ReturnMessage, []byte(output.ReturnMessage)) || result.GasPrice != tx.GasPrice ||
		result.GasLimit != baseline.GasLimit || result.Nonce != baseline.Nonce {
		return vm.DRWAConfigFault("invariant: publishNativeDestinationSettlement")
	}
	// The only allowed change to the already constructed native result is
	// the exclusive owner's reserved terminal Data. No generic discriminator
	// bypass is added to ordinary result filtering.
	copyResult := *result
	copyResult.Data = bytes.Clone(baseline.Data)
	resultRaw, err := sc.marshalizer.Marshal(&copyResult)
	if err != nil || !bytes.Equal(baselineRaw, resultRaw) {
		return vm.DRWAConfigFault("invariant: publishNativeDestinationSettlement")
	}
	function, _, err := sc.argsParser.ParseCallData(string(result.Data))
	if err != nil || function != "DRWASettlementReceipt" {
		return vm.DRWAConfigFault("invariant: publishNativeDestinationSettlement")
	}
	// Charge only the verified local allocation's actual work using the
	// existing native historical economics owner. The remaining allocation
	// was checked against the funded continuation by the resource owner;
	// it is not evidence of any native gas refund or second source fee.
	if len(output.OutputAccounts) != 0 || len(output.DeletedAccounts) != 0 {
		return vm.DRWAContextChanged(nil)
	}
	feeOwner, ok := sc.economicsFee.(interface {
		ComputeFeeForProcessingInEpoch(data.TransactionWithFeeHandler, uint64, uint32) *big.Int
	})
	if !ok {
		return vm.DRWAConfigFault("publishNativeDestinationSettlement")
	}
	fee := feeOwner.ComputeFeeForProcessingInEpoch(tx, destinationGas-output.GasRemaining, sourceEpoch)
	if fee == nil || fee.Sign() < 0 {
		return vm.DRWAConfigFault("invariant: publishNativeDestinationSettlement")
	}
	// The native forwarder retains the exact result. Detach it from the
	// application callback's object before publication.
	raw, err := sc.marshalizer.Marshal(result)
	if err != nil {
		return err
	}
	forward := &smartContractResult.SmartContractResult{}
	if err = sc.marshalizer.Unmarshal(forward, raw); err != nil {
		return err
	}
	if err = sc.scrForwarder.AddIntermediateTransactions([]data.TransactionHandler{forward}, hash); err != nil {
		return err
	}
	// A protected pending cross-shard result is never treated as an
	// informative complete-event/no-op. No fallible state write follows
	// publication; native outer rollback owns any subsequent block failure.
	_ = sc.txLogsProcessor.SaveLog(hash, tx, output.Logs)
	sc.txFeeHandler.ProcessTransactionFee(new(big.Int).Set(fee), big.NewInt(0), hash)
	sc.vmOutputCacher.Put(hash, output, 0)
	return nil
}

// verifyNativeDestinationReservation reconciles the existing native
// preprocessor reservation with native gas computation. The miniblock
// path may not yet have stored GasProvided(hash). No unused work is
// inferred to be either a native refund or a penalty for this leg.
func (sc *scProcessor) verifyNativeDestinationReservation(tx *transaction.Transaction, hash []byte, reservation uint64) error {
	if tx == nil || reservation == 0 || len(hash) != sc.hasher.Size() || check.IfNil(sc.gasHandler) {
		return vm.DRWAConfigFault("invariant: verifyNativeDestinationReservation")
	}
	sender, recipient := sc.shardCoordinator.ComputeId(tx.SndAddr), sc.shardCoordinator.ComputeId(tx.RcvAddr)
	if sender == recipient || recipient != sc.shardCoordinator.SelfId() {
		return vm.DRWAConfigFault("invariant: verifyNativeDestinationReservation")
	}
	_, actual, err := sc.gasHandler.ComputeGasProvidedByTx(sender, recipient, tx)
	if err != nil {
		return vm.DRWAKeepClass(err, err)
	}
	if actual != reservation || sc.gasHandler.GasRefunded(hash) != 0 || sc.gasHandler.GasPenalized(hash) != 0 {
		return vm.DRWAContextChanged(nil)
	}
	return nil
}
