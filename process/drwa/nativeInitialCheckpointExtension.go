package drwa

import (
	"bytes"

	"github.com/multiversx/mx-chain-core-go/core"
	"github.com/multiversx/mx-chain-core-go/core/check"
	"github.com/multiversx/mx-chain-core-go/data"
)

// Per-block extension of this node's INITIAL checkpoints (OQ-1 (B) follow-up,
// coordinator ruling on lane J2 item 2). Every INITIAL checkpoint (the
// factory canonical, state and own-shard walks, the process shard
// metachain-header walk and the selected-meta replay) extends only when an
// INITIAL walk runs. Without DRWA traffic for longer than entry 292's
// retention, the history between a checkpoint and the next target is pruned
// and every validator stops at the next INITIAL operation. So each executed
// block runs the same INITIAL plane composition once, for the block's own
// binding, after BeginBlock and before any transaction:
//   - it is node-local bookkeeping: it writes only this node's retention
//     store (cursors, checkpoints, spills) and opens committed roots
//     read-only; it never stages, charges or writes account state, and its
//     result never reaches the block (the caller ignores it);
//   - caught up, the walk from the executed predecessor reaches the previous
//     block's checkpoint in one invocation: O(new blocks) work per block;
//   - a node that falls behind gets pending and continues at its next block
//     or INITIAL operation; history it does not hold reaches the OQ-1 (B)
//     policy point (degraded, node stop).

// ExtendNativeInitialCheckpoints runs the INITIAL plane composition for the
// block opened by BeginBlock. The caller ignores the error. It reads the one
// evaluated header context of the native hook (SP2-24: no other clock), the
// one the block's own installation began, and requires it to be this block's.
func (f *FinalityImport) ExtendNativeInitialCheckpoints(header data.HeaderHandler) error {
	if f == nil || check.IfNil(header) || !f.nativeInitialPlaneInstalled() {
		return nil
	}
	source := f.evaluatedHeaderTimeSource()
	if check.IfNil(source) {
		return ErrFinalityImport
	}
	context, err := source.EvaluatedHeaderTimeContext()
	if err != nil {
		return err
	}
	identity, shard := context.HeaderIdentity()
	hash, _, _, err := f.ExecutingBlock()
	if err != nil || shard != f.args.SelfShardID || !bytes.Equal(identity, hash) {
		return ErrFinalityImport
	}
	return f.extendNativeInitialCheckpoints(context)
}

// BindNativeInitialCheckpointExtension installs the one time source the
// factory hands to this node's native owners (the native hook, SP2-24),
// unchanged, for the per-block extension. Without it the extension is off.
func (f *FinalityImport) BindNativeInitialCheckpointExtension(time HeaderTimeSource) error {
	if f == nil {
		return ErrFinalityImport
	}
	if check.IfNil(time) {
		return nil // no evaluated-header owner on this construction: extension off
	}
	if check.IfNil(f.args.Accounts) || time.GetAccountsAdapter() != f.args.Accounts || f.extensionTime != nil {
		return ErrFinalityImport
	}
	f.extensionTime = time
	return nil
}

func (f *FinalityImport) evaluatedHeaderTimeSource() HeaderTimeSource { return f.extensionTime }

func (f *FinalityImport) extendNativeInitialCheckpoints(header *HeaderTimeContext) error {
	binding, err := f.nativeInitialCandidate(header)
	if err != nil {
		return err
	}
	return f.verifyNativeInitialPlane(header, binding)
}

// nativeInitialPlaneInstalled reports the INITIAL plane's owners on this
// node: the prior reader of its chain and the native history source.
func (f *FinalityImport) nativeInitialPlaneInstalled() bool {
	if f.args.SelfShardID == core.MetachainShardId {
		if f.metaControlPrior == nil {
			return false
		}
	} else if f.holderPrior == nil || f.args.HolderPriorDomain == nil {
		return false
	}
	_, history := f.args.Source.(NativeInitialPlaneHistorySource)
	_, canonical := f.args.Source.(NativeInitialPlaneCanonicalSource)
	return history && canonical
}
