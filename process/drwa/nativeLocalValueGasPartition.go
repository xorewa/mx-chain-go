package drwa

import (
	"github.com/multiversx/mx-chain-core-go/core"
	"github.com/multiversx/mx-chain-go/common"
	"github.com/multiversx/mx-chain-go/vm"
	vmcommon "github.com/multiversx/mx-chain-vm-common-go"
)

// verifyNativeLocalValueGasPartition reconciles the original's already
// selected protected gate with the actual ordinary intrinsic coefficient and
// native VMOutput before the existing journal publishes either local effect.
// The schedule is the exact map passed to that operation's native built-in
// creator, not a selected DRWA tariff or an independently queried schedule.
// This applies only to the successful local plain FT and origin-only local
// mint (both sender-owned, no return-call-after-error and no extra carrier).
// The original V2 owner alone charges and refunds. No gas is consumed here.
func verifyNativeLocalValueGasPartition(schedule map[string]map[string]uint64, function string,
	provided, gate uint64, output *vmcommon.VMOutput) error {
	switch function {
	case core.BuiltInFunctionESDTTransfer, core.BuiltInFunctionESDTLocalMint:
	default:
		return vm.DRWAConfigFault("invariant: verifyNativeLocalValueGasPartition")
	}
	intrinsic := schedule[common.BuiltInCost][function]
	if intrinsic == 0 || gate == 0 || output == nil || output.ReturnCode != vmcommon.Ok ||
		provided < gate || provided-gate < intrinsic || output.GasRemaining != provided-gate-intrinsic {
		return vm.DRWAConfigFault("invariant: verifyNativeLocalValueGasPartition")
	}
	return nil
}
