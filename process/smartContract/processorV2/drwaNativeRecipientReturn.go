package processorV2

import (
	"bytes"
	"math/big"

	"github.com/multiversx/mx-chain-core-go/data"
	"github.com/multiversx/mx-chain-core-go/data/smartContractResult"
	"github.com/multiversx/mx-chain-core-go/data/transaction"
	"github.com/multiversx/mx-chain-go/vm"
	vmcommon "github.com/multiversx/mx-chain-vm-common-go"
)

// Only the installed destination owner may turn its successfully rolled-back
// native denial into the one authenticated return. No ordinary error path is
// entered after that owner accepts the result.
type nativeDestinationReturnExecutor interface {
	ExecuteDestinationReturn(*transaction.Transaction, []byte, *vmcommon.ContractCallInput, uint64,
		error,
		func(*vmcommon.VMOutput, uint64) (*smartContractResult.SmartContractResult, error),
		func(*vmcommon.VMOutput, *smartContractResult.SmartContractResult, uint64, uint32) error) error
}

type nativeDestinationFailure interface {
	error
	IsNativeDirectFTDestinationFailure() bool
	ReturnCode() vmcommon.ReturnCode
}

func (sc *scProcessor) executeNativeDestinationReturn(owner nativeDestinationSettlementExecutor,
	tx *transaction.Transaction, hash []byte, input *vmcommon.ContractCallInput, reserved uint64,
	failure nativeDestinationFailure) (vmcommon.ReturnCode, error) {
	returner, ok := owner.(nativeDestinationReturnExecutor)
	if !ok || failure == nil || tx == nil || reserved == 0 {
		return vmcommon.ExecutionFailed, vm.DRWAConfigFault("invariant: executeNativeDestinationReturn")
	}
	var built, published *vmcommon.VMOutput
	var baselineRaw []byte
	err := returner.ExecuteDestinationReturn(tx, hash, input, reserved, failure,
		func(output *vmcommon.VMOutput, gas uint64) (*smartContractResult.SmartContractResult, error) {
			if built != nil || published != nil || output == nil || output.ReturnCode == vmcommon.Ok || gas == 0 {
				return nil, vm.DRWAConfigFault("invariant: executeNativeDestinationReturn")
			}
			baseline, _ := sc.createSCRsWhenError(nil, hash, tx,
				output.ReturnCode.String(), []byte(output.ReturnMessage), 0)
			if baseline == nil || baseline.Value == nil || baseline.Value.Sign() != 0 {
				return nil, vm.DRWAConfigFault("invariant: executeNativeDestinationReturn")
			}
			baseline.GasLimit = gas
			baseline.GasPrice = tx.GasPrice
			baselineRaw, _ = sc.marshalizer.Marshal(baseline)
			if len(baselineRaw) == 0 {
				return nil, vm.DRWAConfigFault("invariant: executeNativeDestinationReturn")
			}
			baselineRaw = bytes.Clone(baselineRaw)
			built = output
			return baseline, nil
		}, func(output *vmcommon.VMOutput, result *smartContractResult.SmartContractResult,
			destinationGas uint64, sourceEpoch uint32) error {
			if built == nil || output != built || published != nil || destinationGas > reserved ||
				len(baselineRaw) == 0 {
				return vm.DRWAConfigFault("invariant: executeNativeDestinationReturn")
			}
			if err := sc.verifyNativeDestinationReservation(tx, hash, reserved); err != nil {
				return err
			}
			if err := sc.publishNativeDestinationReturn(tx, hash, output, baselineRaw, result, destinationGas, sourceEpoch); err != nil {
				return err
			}
			published = output
			return nil
		})
	if err != nil {
		return vmcommon.ExecutionFailed, vm.DRWAConfigFault("invariant: executeNativeDestinationReturn", err)
	}
	if built == nil || published != built {
		return vmcommon.ExecutionFailed, vm.DRWAConfigFault("invariant: executeNativeDestinationReturn")
	}
	return failure.ReturnCode(), nil
}

func (sc *scProcessor) publishNativeDestinationReturn(tx *transaction.Transaction, hash []byte,
	output *vmcommon.VMOutput, baselineRaw []byte, result *smartContractResult.SmartContractResult,
	destinationGas uint64, sourceEpoch uint32) error {
	baseline := &smartContractResult.SmartContractResult{}
	if err := sc.marshalizer.Unmarshal(baseline, baselineRaw); err != nil {
		return vm.DRWAConfigFault("invariant: publishNativeDestinationReturn")
	}
	if tx == nil || output == nil || output.ReturnCode == vmcommon.Ok || result == nil ||
		destinationGas == 0 || destinationGas > tx.GasLimit || output.GasRemaining != 0 ||
		(output.GasRefund != nil && output.GasRefund.Sign() != 0) || len(output.OutputAccounts) != 0 ||
		len(output.DeletedAccounts) != 0 || baseline.GasLimit == 0 ||
		result.Value == nil || result.Value.Sign() != 0 || result.GasLimit != baseline.GasLimit ||
		result.GasPrice != tx.GasPrice || !bytes.Equal(result.OriginalTxHash, hash) ||
		!bytes.Equal(result.PrevTxHash, hash) || !bytes.Equal(result.SndAddr, tx.RcvAddr) ||
		!bytes.Equal(result.RcvAddr, tx.SndAddr) || result.Nonce != tx.Nonce ||
		!bytes.Equal(result.ReturnMessage, []byte(output.ReturnMessage)) {
		return vm.DRWAConfigFault("invariant: publishNativeDestinationReturn")
	}
	copyResult := *result
	copyResult.Data = bytes.Clone(baseline.Data)
	raw, err := sc.marshalizer.Marshal(&copyResult)
	if err != nil || !bytes.Equal(raw, baselineRaw) {
		return vm.DRWAConfigFault("invariant: publishNativeDestinationReturn")
	}
	function, _, err := sc.argsParser.ParseCallData(string(result.Data))
	if err != nil || function != "DRWARefundEnvelope" {
		return vm.DRWAConfigFault("invariant: publishNativeDestinationReturn")
	}
	feeOwner, ok := sc.economicsFee.(interface {
		ComputeFeeForProcessingInEpoch(data.TransactionWithFeeHandler, uint64, uint32) *big.Int
	})
	if !ok {
		return vm.DRWAConfigFault("publishNativeDestinationReturn")
	}
	fee := feeOwner.ComputeFeeForProcessingInEpoch(tx, destinationGas-output.GasRemaining, sourceEpoch)
	if fee == nil || fee.Sign() < 0 {
		return vm.DRWAConfigFault("invariant: publishNativeDestinationReturn")
	}
	encoded, err := sc.marshalizer.Marshal(result)
	if err != nil {
		return err
	}
	forward := &smartContractResult.SmartContractResult{}
	if err = sc.marshalizer.Unmarshal(forward, encoded); err != nil {
		return err
	}
	if err = sc.scrForwarder.AddIntermediateTransactions([]data.TransactionHandler{forward}, hash); err != nil {
		return err
	}
	_ = sc.txLogsProcessor.SaveLog(hash, tx, output.Logs)
	sc.txFeeHandler.ProcessTransactionFee(new(big.Int).Set(fee), big.NewInt(0), hash)
	sc.vmOutputCacher.Put(hash, output, 0)
	return nil
}
