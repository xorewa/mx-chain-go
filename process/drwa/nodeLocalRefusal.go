package drwa

import (
	"github.com/multiversx/mx-chain-go/vm"
)

// The native original owners (holder decision, initial supply, value) map a
// closed list of refusal sentinels to the public refusal: an ordinary failed
// transaction (nativeDirectHolderRefusal). A sentinel must therefore only
// ever stand for a result every node computes from the transaction bytes and
// committed state. A cause that depends on this node's own availability - a
// DRWA execution fault, an unavailable validator set or a trie node missing
// from storage - stops this node (entry 326) and must never be replaced by a
// sentinel: another node that can serve the read would apply the original,
// so the replacement splits consensus (entries 326 and 334; Architecture
// L3797-3799).

// nodeLocalFault reports whether err carries a node-local availability class
// that stops this node. Pending native work (vm.ErrDRWANativeWorkPending) is
// not a fault: it fails the block and is retried, and it never stops the node.
func nodeLocalFault(err error) bool {
	// Thin wrapper of the one classifier (ERROR_CLASS_RULES r2 §1.5).
	return vm.ClassOfDRWAError(err) == vm.DRWANodeLocal
}

// deterministicCause reports whether err is a deterministic cause (or nil):
// not node-local and not pending (Round 57).
func deterministicCause(err error) bool {
	return vm.ClassOfDRWAError(err) == vm.DRWADeterministic
}

// keepNodeLocalFault returns refusal unless cause is node-local, in which
// case cause keeps its class and stops this node. A nil cause (the guard's
// other condition failed) is the refusal.
func keepNodeLocalFault(cause, refusal error) error {
	// Thin wrapper of the vm propagator: pending work keeps its own class
	// (block-failing, never public); a node-local cause is marked.
	return vm.DRWAKeepClass(cause, refusal)
}
