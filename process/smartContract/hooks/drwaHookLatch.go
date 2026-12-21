package hooks

import (
	"sync"

	"github.com/multiversx/mx-chain-go/vm"
)

// drwaHookLatch is the R-4 transaction latch (REVIEW_RECHECK R-4, error
// class rules r2 §2.3 and r3 §3). vm-go turns an error of a contract's
// built-in call into the contract's own failure, so a node-local or pending
// DRWA error a hook returned there would become a public outcome on this
// node only. The hook records the first such error of the outermost
// processor entry; the entry then fails the block instead.
//
// It is transaction-scoped: cleared only when the outermost entry begins
// (nesting depth 0 -> 1, L-1), read when it ends, and never touched by
// ResetCounters, which processors call mid-transaction.
type drwaHookLatch struct {
	mut     sync.Mutex
	depth   int
	failure error
}

// BeginDRWATransaction marks the start of a top-level processor entry.
// Entries nest (a smart contract result that runs a built-in and a contract
// call); only the outermost one clears the latch.
func (bh *BlockChainHookImpl) BeginDRWATransaction() {
	bh.drwaLatch.mut.Lock()
	defer bh.drwaLatch.mut.Unlock()
	if bh.drwaLatch.depth == 0 {
		bh.drwaLatch.failure = nil
	}
	bh.drwaLatch.depth++
}

// EndDRWATransaction marks the end of a processor entry. The outermost
// entry receives the latched failure, marked node-local unless it is
// pending work; inner entries receive nil and leave the latch set.
func (bh *BlockChainHookImpl) EndDRWATransaction() error {
	bh.drwaLatch.mut.Lock()
	defer bh.drwaLatch.mut.Unlock()
	if bh.drwaLatch.depth > 0 {
		bh.drwaLatch.depth--
	}
	if bh.drwaLatch.depth != 0 {
		return nil
	}
	failure := bh.drwaLatch.failure
	bh.drwaLatch.failure = nil
	return vm.DRWAMarkNodeLocal(failure)
}

// noteDRWAHookFailure is set only by DRWA hook code: the built-in admission
// and the result of a built-in call. Only vm.IsDRWAHookFailure errors latch.
func (bh *BlockChainHookImpl) noteDRWAHookFailure(err error) {
	if !vm.IsDRWAHookFailure(err) {
		return
	}
	bh.drwaLatch.mut.Lock()
	defer bh.drwaLatch.mut.Unlock()
	if bh.drwaLatch.failure == nil {
		bh.drwaLatch.failure = err
	}
}
