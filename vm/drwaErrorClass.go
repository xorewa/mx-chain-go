package vm

import (
	"errors"
	"fmt"

	"github.com/multiversx/mx-chain-core-go/core"
	"github.com/multiversx/mx-chain-go/state"
)

// DRWAErrorClass is the consensus class of a DRWA failure (ERROR_CLASS_RULES
// r1 §1.3, r2 §1.5). Deterministic: decided by committed chain state and the
// transaction alone, identical on every node, so it may become an ordinary
// public outcome. NodeLocal: decided by this node's own storage, retention,
// cursor, budget or configuration; it must fail the block, never become
// public. Pending: this node's resumable work has not reached its target; it
// fails the block for retry and is never latched or a stop.
type DRWAErrorClass uint8

const (
	DRWADeterministic DRWAErrorClass = iota
	DRWANodeLocal
	DRWAPending
)

// ClassOfDRWAError is the one classifier used by every mapping of a DRWA
// failure to a public outcome, a stop or a retry.
//
// Construction invariant (lane I item 3): a cause without a recognized
// marker is deterministic. The mapping sites pass the plain content
// sentinels of committed data through this classifier, so the default
// cannot be node-local; instead no node-local, store or pending source
// reaches a mapping site unclassified:
//   - node-local and pending causes are made only by the creators below
//     (TestQualLaneI2DirectProducerTwoTierPin; creator census
//     TestQualClaudeN2SelectedHistoryEntryWrapsNodeLocal; pending census
//     TestQualClaudeN2NativeWorkPendingProducersAndConsumers);
//   - a store error of a DRWA-owned file is classified at its call:
//     TestQualLaneI2RuleFNoStoreErrorFlattening (no `||` flattening) and
//     TestQualLaneI3Item3StoreErrorsClassifiedBeforeMapping (every checked
//     error of a storer call goes to a node-local or pending creator, and a
//     trie or accounts error is propagated or classified, never replaced or
//     swallowed; the remaining functions are allow-listed with a reason);
//   - positive store evidence of the upstream trie (a missing trie node,
//     trie/node.go getNodeFromDBAndDecode) and a closing store are
//     recognized here through any wrapping (drwaStoreEvidence).
func ClassOfDRWAError(err error) DRWAErrorClass {
	switch {
	case err == nil:
		return DRWADeterministic
	case errors.Is(err, state.ErrRollbackFailed):
		// A failed revert is terminal local state, even if the native
		// operation that led to it was otherwise resumable pending work.
		return DRWANodeLocal
	case errors.Is(err, ErrDRWANativeWorkPending):
		return DRWAPending
	case errors.Is(err, ErrDRWAExecution), errors.Is(err, ErrDRWAValidatorSetUnavailable),
		drwaStoreEvidence(DRWAOriginalError(err)):
		return DRWANodeLocal
	}
	return DRWADeterministic
}

// drwaStoreEvidence is positive evidence of this node's store fault (rule P,
// r1 §1.2): a trie node the upstream storage reports as missing, or a store
// that is closing. Upstream's IsGetNodeFromDBError excludes the closing
// case; a read that failed because this node's store is closing is still
// this node's, never a fact of the chain.
func drwaStoreEvidence(err error) bool {
	return core.IsGetNodeFromDBError(err) || core.IsClosingError(err)
}

// The creators below are the only functions meant to produce the two
// non-deterministic classes (invariant I1). Each keeps its cause for
// errors.Is.

// DRWAStoreFault (S1) marks positive store evidence only (rule P): an error
// the upstream trie or storage reports as a missing node, or a closing
// store. Any other error is returned unchanged, keeping its own class.
func DRWAStoreFault(err error) error {
	if err == nil || errors.Is(err, ErrDRWAExecution) || !drwaStoreEvidence(DRWAOriginalError(err)) {
		return err
	}
	return fmt.Errorf("%w: %w", ErrDRWAExecution, err)
}

// DRWALocalRecordFault (S2): a record this node itself retains (a cursor,
// checkpoint, carried spill or retained header) is absent or unreadable.
// Optional causes are kept for errors.Is (the caller's sentinel, the store
// error); the class stays node-local.
func DRWALocalRecordFault(kind string, causes ...error) error {
	return drwaWithCauses(fmt.Errorf("%w: local DRWA record unavailable: %s", ErrDRWAExecution, kind), causes)
}

func drwaWithCauses(fault error, causes []error) error {
	for _, cause := range causes {
		if cause != nil {
			return errors.Join(append([]error{fault}, causes...)...)
		}
	}
	return fault
}

// DRWAContextChanged (S3): this node's own execution context changed under a
// detached read in the same invocation.
func DRWAContextChanged(cause error) error {
	if cause == nil {
		return fmt.Errorf("%w: DRWA execution context changed", ErrDRWAExecution)
	}
	if errors.Is(cause, ErrDRWAExecution) {
		return cause
	}
	return fmt.Errorf("%w: DRWA execution context changed: %w", ErrDRWAExecution, cause)
}

// DRWAConfigFault (S4): this node's construction or configuration cannot
// serve the read (an absent owner, a too-small configured bound). Optional
// causes are kept for errors.Is.
func DRWAConfigFault(kind string, causes ...error) error {
	return drwaWithCauses(fmt.Errorf("%w: DRWA node configuration: %s", ErrDRWAExecution, kind), causes)
}

// DRWAWorkPending (S5): this node's resumable progress has not reached its
// target. The cause is kept for errors.Is.
func DRWAWorkPending(cause error) error {
	if cause == nil {
		return ErrDRWANativeWorkPending
	}
	if errors.Is(cause, ErrDRWANativeWorkPending) {
		return cause
	}
	return fmt.Errorf("%w: %w", ErrDRWANativeWorkPending, cause)
}

// DRWAMarkNodeLocal is a propagator, not a creator: it never assigns a
// class. A node-local error that carries only its own marker (an
// unavailable validator set, a trie node missing from storage) gets the
// vm.ErrDRWAExecution marker that every block-failing consumer tests, so
// it fails the block and stops the node. Every other error, nil and
// pending work are returned unchanged.
func DRWAMarkNodeLocal(err error) error {
	if ClassOfDRWAError(err) != DRWANodeLocal || errors.Is(err, ErrDRWAExecution) {
		return err
	}
	return errors.Join(ErrDRWAExecution, err)
}

// DRWAKeepClass is the propagator of a flattening site (r1 §1.2 rule W): it
// never creates a class. Pending work is returned unchanged, a node-local
// cause is returned marked (DRWAMarkNodeLocal), and every other cause,
// including nil (the guard's other condition failed), is the caller's
// refusal.
func DRWAKeepClass(cause, refusal error) error {
	switch ClassOfDRWAError(cause) {
	case DRWAPending:
		return cause
	case DRWANodeLocal:
		return DRWAMarkNodeLocal(cause)
	}
	return refusal
}

// IsDRWAHookFailure is the R-4 hook latch predicate (r2 §2.3): an error a
// DRWA hook returned inside a contract's built-in call that must fail the
// whole transaction's block instead of becoming the contract's own failure.
// It holds for vm.ErrDRWAExecution (pending work included) and an
// unavailable validator set, and never for a bare upstream missing trie node:
// upstream never constructs these DRWA sentinels, so an ordinary built-in
// keeps its upstream outcome.
func IsDRWAHookFailure(err error) bool {
	return errors.Is(err, ErrDRWAExecution) || errors.Is(err, ErrDRWAValidatorSetUnavailable) ||
		errors.Is(err, ErrDRWANativeWorkPending)
}
