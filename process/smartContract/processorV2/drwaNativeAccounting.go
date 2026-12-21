package processorV2

import (
	"bytes"
	"math/big"

	"github.com/multiversx/mx-chain-core-go/core"
	"github.com/multiversx/mx-chain-core-go/data"
	"github.com/multiversx/mx-chain-core-go/data/smartContractResult"
	"github.com/multiversx/mx-chain-go/vm"
	vmcommon "github.com/multiversx/mx-chain-vm-common-go"
)

// drwaNativeSuccessAccounting reconciles the native fee calculation's exact
// gas partition, for the direct, unrelayed, lease-bound original only. The
// actual fee given to the accumulator must agree; forwarding is not charged
// here, and a remote refund must be present in the actual forwarded results.
func (sc *scProcessor) drwaNativeSuccessAccounting(tx data.TransactionHandler, hash []byte,
	output *vmcommon.VMOutput, results []data.TransactionHandler, fee *big.Int, completed bool) (vm.DRWANativeAccounting, error) {
	used, err := core.SafeSubUint64(tx.GetGasLimit(), output.GasRemaining)
	if err != nil {
		return vm.DRWANativeAccounting{}, err
	}
	for _, account := range output.OutputAccounts {
		if sc.isSelfShard(account.Address) {
			continue
		}
		for _, transfer := range account.OutputTransfers {
			used, err = core.SafeSubUint64(used, transfer.GasLimit)
			if err != nil {
				return vm.DRWANativeAccounting{}, err
			}
			used, err = core.SafeSubUint64(used, transfer.GasLocked)
			if err != nil {
				return vm.DRWANativeAccounting{}, err
			}
		}
		used, err = core.SafeAddUint64(used, account.GasUsed)
		if err != nil {
			return vm.DRWANativeAccounting{}, err
		}
	}
	base := sc.economicsFee.ComputeGasLimit(tx)
	processing, err := core.SafeSubUint64(used, base)
	if err != nil {
		return vm.DRWANativeAccounting{}, err
	}
	expected := sc.economicsFee.ComputeFeeForProcessing(tx, processing)
	local := sc.isSelfShard(tx.GetSndAddr())
	if local {
		expected = new(big.Int).Add(expected, sc.economicsFee.ComputeMoveBalanceFee(tx))
	} else {
		used = processing
	}
	if expected.Cmp(fee) != 0 {
		return vm.DRWANativeAccounting{}, vm.DRWAConfigFault("invariant: drwaNativeSuccessAccounting")
	}
	refund := sc.economicsFee.ComputeFeeForProcessing(tx, output.GasRemaining)
	var beneficiary, refundSCRHash []byte
	if refund.Sign() != 0 {
		beneficiary = tx.GetSndAddr()
		if !local {
			matches := 0
			for _, result := range results {
				scr, ok := result.(*smartContractResult.SmartContractResult)
				if ok && bytes.Equal(scr.OriginalTxHash, hash) && bytes.Equal(scr.PrevTxHash, hash) &&
					bytes.Equal(scr.SndAddr, tx.GetRcvAddr()) && bytes.Equal(scr.RcvAddr, beneficiary) &&
					scr.Value != nil && scr.Value.Cmp(refund) == 0 {
					matches++
					refundSCRHash, err = core.CalculateHash(sc.marshalizer, sc.hasher, scr)
					if err != nil {
						return vm.DRWANativeAccounting{}, err
					}
				}
			}
			if matches != 1 {
				return vm.DRWANativeAccounting{}, vm.DRWAConfigFault("invariant: drwaNativeSuccessAccounting")
			}
		}
	}
	return vm.DRWANativeAccounting{OriginalHash: hash, ChargedGas: used, RefundGas: output.GasRemaining,
		FeeAtomic: fee, RefundAtomic: refund, RefundBeneficiary: beneficiary, RefundSCRHash: refundSCRHash, NativeCompleted: completed, LocalRefund: local && refund.Sign() != 0}, nil
}

func (sc *scProcessor) drwaNativeRefusalAccounting(tx data.TransactionHandler, hash []byte, fee *big.Int) (vm.DRWANativeAccounting, error) {
	used := tx.GetGasLimit()
	expected := sc.economicsFee.ComputeTxFee(tx)
	if !sc.isSelfShard(tx.GetSndAddr()) {
		var err error
		used, err = core.SafeSubUint64(used, sc.economicsFee.ComputeGasLimit(tx))
		if err != nil {
			return vm.DRWANativeAccounting{}, err
		}
		expected = new(big.Int).Sub(expected, sc.economicsFee.ComputeMoveBalanceFee(tx))
	}
	if expected.Cmp(fee) != 0 {
		return vm.DRWANativeAccounting{}, vm.DRWAConfigFault("invariant: drwaNativeRefusalAccounting")
	}
	return vm.DRWANativeAccounting{OriginalHash: hash, ChargedGas: used, FeeAtomic: fee,
		RefundAtomic: big.NewInt(0), Refused: true}, nil
}
