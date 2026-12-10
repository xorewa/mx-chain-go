package block

import (
	"fmt"

	"github.com/multiversx/mx-chain-core-go/core/check"
	"github.com/multiversx/mx-chain-core-go/data"
	"github.com/multiversx/mx-chain-go/dataRetriever"
	"github.com/multiversx/mx-chain-go/process"
	"github.com/multiversx/mx-chain-go/vm"
)

// beginDRWAFinalityImport is the deterministic import phase of a V3 block
// execution (Part A 6.1): the account stores are at the parent's executed root
// and nothing of this block has been applied. An error refuses the execution
// of the block on this node; the caller's failure path reverts every store.
func (bp *baseProcessor) beginDRWAFinalityImport(header data.HeaderHandler, headerHash []byte) error {
	if check.IfNil(bp.drwaFinalityImport) {
		return nil
	}

	return bp.drwaFinalityImport.BeginBlock(header, headerHash)
}

// endDRWAFinalityImport closes the execution opened by the import phase, after
// the native commit of the block state or when the block state is reverted.
func (bp *baseProcessor) endDRWAFinalityImport(committed bool) {
	if check.IfNil(bp.drwaFinalityImport) {
		return
	}

	bp.drwaFinalityImport.EndBlock(committed)
}

// A nil capability leaves every ordinary writer unchanged.
func (bp *baseProcessor) nativeWindowRetention() process.DRWANativeWindowRetention {
	if check.IfNil(bp.drwaFinalityImport) {
		return nil
	}
	owner, ok := bp.drwaFinalityImport.(interface {
		NativeWindowRetention() process.DRWANativeWindowRetention
	})
	if !ok {
		return nil
	}
	return owner.NativeWindowRetention()
}

func (bp *baseProcessor) pinNativeWindow(owner process.DRWANativeWindowRetention, unit dataRetriever.UnitType, header data.HeaderHandler, hash, raw []byte) error {
	if owner == nil || !header.IsHeaderV3() {
		return nil
	}
	var settled data.HeaderHandler
	nonce, settledHash := bp.forkDetector.GetHighestSettledBlockInfo()
	if len(settledHash) != 0 {
		var err error
		settled, err = bp.getHeaderFromHash(true, settledHash, bp.shardCoordinator.SelfId())
		if err != nil || check.IfNil(settled) || settled.GetNonce() != nonce {
			return fmt.Errorf("%w: settled retention frontier unavailable", vm.ErrDRWAExecution)
		}
		// The first V3 commit has no earlier V3 frontier.
		if !settled.IsHeaderV3() {
			settled, settledHash = nil, nil
		}
	}
	return owner.PinNativeWindowRecord(unit, header, hash, raw, settled, settledHash)
}

func (bp *baseProcessor) pinNativeWindowExecutionResult(owner process.DRWANativeWindowRetention, result data.BaseExecutionResultHandler, raw []byte) error {
	if owner == nil {
		return nil
	}
	header, err := bp.getHeaderFromHash(true, result.GetHeaderHash(), bp.shardCoordinator.SelfId())
	if err != nil || check.IfNil(header) {
		return fmt.Errorf("%w: native result origin unavailable", vm.ErrDRWAExecution)
	}
	if header.GetEpoch() != result.GetHeaderEpoch() || header.GetNonce() != result.GetHeaderNonce() || header.GetRound() != result.GetHeaderRound() {
		return vm.ErrDRWAExecution
	}
	return bp.pinNativeWindow(owner, dataRetriever.ExecutionResultsUnit, header, result.GetHeaderHash(), raw)
}

// Retention failure is a protected evidence fault, not a change to native
// block commit, its storage bytes, or its pruning rules.
func (bp *baseProcessor) observeNativeWindow(unit dataRetriever.UnitType, header data.HeaderHandler, hash, raw []byte) {
	owner := bp.nativeWindowRetention()
	if err := bp.pinNativeWindow(owner, unit, header, hash, raw); err != nil {
		owner.RecordNativeWindowFault(err)
	}
}

func (bp *baseProcessor) observeNativeWindowExecutionResult(result data.BaseExecutionResultHandler, raw []byte) {
	owner := bp.nativeWindowRetention()
	if err := bp.pinNativeWindowExecutionResult(owner, result, raw); err != nil {
		owner.RecordNativeWindowFault(err)
	}
}

func (bp *baseProcessor) advanceNativeWindow(header data.HeaderHandler, hash []byte) {
	owner := bp.nativeWindowRetention()
	if owner == nil || !header.IsHeaderV3() {
		return
	}
	if err := owner.AdvanceNativeWindow(header, hash); err != nil {
		owner.RecordNativeWindowFault(err)
	}
}
