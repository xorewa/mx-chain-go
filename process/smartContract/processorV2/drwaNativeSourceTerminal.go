package processorV2

import (
	"bytes"
	"errors"
	"math"
	"math/big"

	"github.com/multiversx/mx-chain-core-go/data"
	"github.com/multiversx/mx-chain-core-go/data/smartContractResult"
	nativeTx "github.com/multiversx/mx-chain-core-go/data/transaction"
	"github.com/multiversx/mx-chain-go/process/smartContract/scrCommon"
	"github.com/multiversx/mx-chain-go/vm"
	vmcommon "github.com/multiversx/mx-chain-vm-common-go"
)

// The ordinary SCR dispatch calls this only after the installed classified
// owner selects a result. Its prior pending signal remains mandatory; a
// recognizable name or a substitute owner is not terminal authority.
type nativeDirectFTSourceTerminalOwner interface {
	ExecuteSourceTerminal(*smartContractResult.SmartContractResult, []byte,
		func(*nativeTx.Transaction, uint32, uint64, uint64, uint64) (*big.Int, *big.Int, error)) (*scrCommon.NativeDirectFTTerminalEconomics, error)
}

func (sc *scProcessor) tryNativeSourceTerminal(scr *smartContractResult.SmartContractResult,
	hash []byte, pending error) (vmcommon.ReturnCode, bool, error) {
	owner, ok := sc.drwaDirectHolderOwner.(nativeDirectFTSourceTerminalOwner)
	if !ok || scr == nil || !errors.Is(pending, vm.ErrDRWAExecution) {
		return vmcommon.ExecutionFailed, false, nil
	}
	name, _, _ := bytes.Cut(scr.Data, []byte{'@'})
	if string(name) != "DRWASettlementReceipt" && string(name) != "DRWARefundEnvelope" {
		return vmcommon.ExecutionFailed, false, nil
	}
	feeOwner, ok := sc.economicsFee.(interface {
		ComputeFeeForProcessingInEpoch(data.TransactionWithFeeHandler, uint64, uint32) *big.Int
	})
	if !ok {
		return vmcommon.ExecutionFailed, true, vm.DRWAConfigFault("tryNativeSourceTerminal")
	}
	quote := func(original *nativeTx.Transaction, epoch uint32, destinationGas, terminalGas, refundGas uint64) (*big.Int, *big.Int, error) {
		if original == nil || destinationGas == 0 || terminalGas == 0 ||
			destinationGas > math.MaxUint64-terminalGas ||
			destinationGas+terminalGas > math.MaxUint64-refundGas {
			return nil, nil, vm.DRWAConfigFault("invariant: tryNativeSourceTerminal")
		}
		fee := feeOwner.ComputeFeeForProcessingInEpoch(original, terminalGas, epoch)
		refund := feeOwner.ComputeFeeForProcessingInEpoch(original, refundGas, epoch)
		destination := feeOwner.ComputeFeeForProcessingInEpoch(original, destinationGas, epoch)
		whole := feeOwner.ComputeFeeForProcessingInEpoch(original, destinationGas+terminalGas+refundGas, epoch)
		if fee == nil || refund == nil || destination == nil || whole == nil || fee.Sign() <= 0 ||
			refund.Sign() < 0 || destination.Sign() <= 0 ||
			new(big.Int).Add(new(big.Int).Add(new(big.Int).Set(fee), destination), refund).Cmp(whole) != 0 {
			return nil, nil, vm.DRWAConfigFault("invariant: tryNativeSourceTerminal")
		}
		return fee, refund, nil
	}
	economics, err := owner.ExecuteSourceTerminal(scr, hash, quote)
	if err != nil {
		return vmcommon.ExecutionFailed, true, err
	}
	if economics == nil {
		return vmcommon.Ok, true, nil // authenticated terminal duplicate
	}
	if economics.FeeAtomic == nil || economics.RefundAtomic == nil ||
		economics.ChargedGas == 0 || !bytes.Equal(economics.ResultHash, hash) {
		return vmcommon.ExecutionFailed, true, vm.DRWAConfigFault("invariant: tryNativeSourceTerminal")
	}
	sc.txFeeHandler.ProcessTransactionFee(economics.FeeAtomic, big.NewInt(0), hash)
	sc.gasHandler.SetGasRefunded(economics.RefundGas, hash)
	sc.vmOutputCacher.Put(hash, &vmcommon.VMOutput{ReturnCode: vmcommon.Ok,
		GasRemaining: economics.RefundGas}, 0)
	return vmcommon.Ok, true, nil
}
