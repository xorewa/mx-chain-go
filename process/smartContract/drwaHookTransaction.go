package smartContract

import (
	vmcommon "github.com/multiversx/mx-chain-vm-common-go"
)

// drwaHookTransactionLatch is the R-4 transaction latch of the blockchain
// hook (hooks/drwaHookLatch.go). A hook without it (no DRWA) leaves every
// entry upstream-identical.
type drwaHookTransactionLatch interface {
	BeginDRWATransaction()
	EndDRWATransaction() error
}

// beginDRWAHookTransaction opens a top-level entry on the hook latch and
// returns its deferred end. When the outermost entry ends with a latched
// DRWA hook failure (vm.IsDRWAHookFailure: node-local or pending, raised
// inside a contract's built-in call that vm-go would turn into the
// contract's own failure), the entry returns ExecutionFailed with that
// error, which carries vm.ErrDRWAExecution, so the block fails. Otherwise
// the entry's own results are unchanged.
func (sc *scProcessor) beginDRWAHookTransaction() func(code *vmcommon.ReturnCode, err *error) {
	latch, ok := sc.blockChainHook.(drwaHookTransactionLatch)
	if !ok {
		return func(*vmcommon.ReturnCode, *error) {}
	}
	latch.BeginDRWATransaction()
	return func(code *vmcommon.ReturnCode, err *error) {
		if failure := latch.EndDRWATransaction(); failure != nil {
			*code, *err = vmcommon.ExecutionFailed, failure
		}
	}
}
