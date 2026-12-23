package drwa

import (
	"math/big"

	"github.com/multiversx/mx-chain-core-go/core"
	"github.com/multiversx/mx-chain-core-go/core/check"
	nativeTx "github.com/multiversx/mx-chain-core-go/data/transaction"
	"github.com/multiversx/mx-chain-go/process"
	"github.com/multiversx/mx-chain-go/sharding"
	"github.com/multiversx/mx-chain-go/vm"
	vmcommon "github.com/multiversx/mx-chain-vm-common-go"
)

// selectSuppressedRecipientOriginal identifies only the approved plain
// cross-shard original, locally classified as regulated. Its caller, when
// explicitly wired, returns Ok without native credit, fee or refund work.
// This selection is not bound to the production destination processor.
func selectSuppressedRecipientOriginal(tx *nativeTx.Transaction, parser process.ArgumentsParser,
	shards sharding.Coordinator, classified func([]byte) (bool, error)) (bool, error) {
	if check.IfNil(parser) || check.IfNil(shards) || classified == nil {
		return false, vm.DRWAConfigFault("recipient original suppression")
	}
	if tx == nil || tx.Value == nil || tx.Value.Sign() != 0 || len(tx.GuardianAddr) != 0 ||
		len(tx.GuardianSignature) != 0 || len(tx.RelayerAddr) != 0 || len(tx.RelayerSignature) != 0 ||
		len(tx.SndAddr) != len(core.SystemAccountAddress) || len(tx.RcvAddr) != len(core.SystemAccountAddress) ||
		core.IsSmartContractAddress(tx.SndAddr) || core.IsSystemAccountAddress(tx.SndAddr) ||
		core.IsSmartContractAddress(tx.RcvAddr) || core.IsSystemAccountAddress(tx.RcvAddr) ||
		shards.ComputeId(tx.SndAddr) == shards.SelfId() || shards.ComputeId(tx.RcvAddr) != shards.SelfId() {
		return false, nil
	}
	name, args, err := parser.ParseCallData(string(tx.Data))
	if err != nil || name != core.BuiltInFunctionESDTTransfer || len(args) != 2 ||
		!vmcommon.ValidateToken(args[0]) || len(args[1]) == 0 || args[1][0] == 0 ||
		new(big.Int).SetBytes(args[1]).Sign() <= 0 {
		return false, nil
	}
	regulated, err := classified(args[0])
	if err != nil {
		return false, vm.DRWALocalRecordFault("recipient original classification", err)
	}
	return regulated, nil
}
