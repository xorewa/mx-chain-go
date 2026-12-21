package block

import (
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

	if err := bp.drwaFinalityImport.BeginBlock(header, headerHash); err != nil {
		return err
	}
	// Node-local bookkeeping (OQ-1 (B) follow-up): extend this node's INITIAL
	// checkpoints for every executed block, with or without DRWA traffic. It
	// writes no account state and its result never reaches the block.
	if extension, ok := bp.drwaFinalityImport.(interface {
		ExtendNativeInitialCheckpoints(data.HeaderHandler) error
	}); ok {
		if err := extension.ExtendNativeInitialCheckpoints(header); err != nil {
			log.Trace("DRWA INITIAL checkpoint extension not complete for this block", "error", err)
		}
	}
	return nil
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
			return vm.DRWALocalRecordFault("settled retention frontier unavailable")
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
		return vm.DRWALocalRecordFault("native result origin unavailable")
	}
	if header.GetEpoch() != result.GetHeaderEpoch() || header.GetNonce() != result.GetHeaderNonce() || header.GetRound() != result.GetHeaderRound() {
		return vm.DRWAConfigFault("invariant: pinNativeWindowExecutionResult")
	}
	return bp.pinNativeWindow(owner, dataRetriever.ExecutionResultsUnit, header, result.GetHeaderHash(), raw)
}

// Retention failure is a protected evidence fault, not a change to native
// block commit, its storage bytes, or its pruning rules. The fault names the
// native save and the header being processed; the owner reports the first.
func (bp *baseProcessor) observeNativeWindow(unit dataRetriever.UnitType, header data.HeaderHandler, hash, raw []byte) {
	owner := bp.nativeWindowRetention()
	if err := bp.pinNativeWindow(owner, unit, header, hash, raw); err != nil {
		owner.RecordNativeWindowFault(bp.nativeWindowFault("pin "+unit.String(), header.GetShardID(), header.GetEpoch(), header.GetRound(), header.GetNonce(), err))
	}
}

func (bp *baseProcessor) observeNativeWindowExecutionResult(result data.BaseExecutionResultHandler, raw []byte) {
	owner := bp.nativeWindowRetention()
	if err := bp.pinNativeWindowExecutionResult(owner, result, raw); err != nil {
		owner.RecordNativeWindowFault(bp.nativeWindowFault("pin "+dataRetriever.ExecutionResultsUnit.String(), bp.shardCoordinator.SelfId(),
			result.GetHeaderEpoch(), result.GetHeaderRound(), result.GetHeaderNonce(), err))
	}
}

func (bp *baseProcessor) advanceNativeWindow(header data.HeaderHandler, hash []byte) {
	owner := bp.nativeWindowRetention()
	if owner == nil || !header.IsHeaderV3() {
		return
	}
	// A closing owner refuses the settled-frontier move; it is not a native
	// write, and the next start resumes from the persisted frontier.
	release, err := bp.drwaNativeSaveScope()
	if err != nil {
		return
	}
	defer release()
	if err = owner.AdvanceNativeWindow(header, hash); err != nil {
		owner.RecordNativeWindowFault(bp.nativeWindowFault("advance settled window", header.GetShardID(), header.GetEpoch(), header.GetRound(), header.GetNonce(), err))
	}
}

func (bp *baseProcessor) nativeWindowFault(operation string, headerShard, epoch uint32, round, nonce uint64, err error) error {
	return &process.DRWANativeWindowFault{Operation: operation, SelfShard: bp.shardCoordinator.SelfId(), HeaderShard: headerShard,
		Epoch: epoch, Round: round, Nonce: nonce, Err: err}
}

// drwaNativeSaveGate is the window owner's optional shutdown gate.
type drwaNativeSaveGate interface {
	EnterNativeSave() (func(), error)
}

func noNativeSaveRelease() {}

// drwaNativeSaveScope admits block work before its first native save while
// the DRWA owner is open. A closing owner refuses new work: the block is
// neither executed nor committed here, so no native write follows a capture
// the closing history refuses. Without a window owner it is a no-op.
func (bp *baseProcessor) drwaNativeSaveScope() (func(), error) {
	gate, ok := bp.nativeWindowRetention().(drwaNativeSaveGate)
	if !ok {
		return noNativeSaveRelease, nil
	}
	return gate.EnterNativeSave()
}
