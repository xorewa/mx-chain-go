package drwa

import (
	"errors"

	"github.com/multiversx/mx-chain-go/storage"
	"github.com/multiversx/mx-chain-go/vm"
)

// OQ-1 (B), owner entry 337 item 2: "(B) now, with (C) designed before any
// production network". Entry 292 retention is unchanged. A DRWA validator
// without its own verified INITIAL checkpoint, whose storage no longer holds
// the native history the INITIAL walk reads, cannot execute DRWA INITIAL
// operations: it marks itself degraded and stops (entry 326) until an
// operator copies the raw history to it from another node, which it then
// verifies itself at its next INITIAL operation. The condition is this
// node's storage: node-local (a configuration fault), never a public refusal.

// ErrInitialHistoryUnavailable marks a full-depth INITIAL walk read that this
// node's own storage does not hold: a committed header, its nonce index or its
// execution result, a retained metachain header, or a trie node of a
// committed historical root. Joined to a node-local fault, never alone.
var ErrInitialHistoryUnavailable = errors.New("DRWA INITIAL native history is not held by this node")

// ErrInitialCheckpointCorrupt marks this node's own INITIAL checkpoint record
// failing its format or digest: a local record fault; the node stops and is
// resynced.
var ErrInitialCheckpointCorrupt = errors.New("DRWA INITIAL checkpoint record of this node is corrupt")

// ErrInitialHistoryCorrupt marks a full-depth INITIAL walk read whose stored
// record is not the committed one (bytes that do not hash to the committed
// identity, or a nonce index naming another hash): node-local corruption.
// Under entry 326 the node stops and keeps its degraded marker.
var ErrInitialHistoryCorrupt = errors.New("DRWA INITIAL native history record of this node is corrupt")

// InitialHistoryCorruptFault joins the corruption marker to a node-local fault.
func InitialHistoryCorruptFault(nodeLocal error) error {
	return errors.Join(nodeLocal, ErrInitialHistoryCorrupt)
}

// The walk names of the policy point (one marker each).
const (
	InitialHistoryWalkCanonical = "canonical"
	InitialHistoryWalkState     = "state"
	InitialHistoryWalkOwnShard  = "own-shard"
	InitialHistoryWalkShardMeta = "shard-meta"
)

// InitialHistoryAvailabilityPolicy is the one OQ-1 (B) policy point. It is
// owned by the installed native retention owner (the original factory's
// drwaFinalityEvidence), which persists the degraded marker, publishes the
// degraded status and stops the node. Detached fixtures have none: the walk
// error is then returned unchanged.
type InitialHistoryAvailabilityPolicy interface {
	// InitialHistoryUnavailable applies the policy to the final error of one
	// walk invocation and returns the error to report. Errors that are
	// not ErrInitialHistoryUnavailable, ErrInitialHistoryCorrupt or
	// ErrInitialCheckpointCorrupt are returned unchanged.
	InitialHistoryUnavailable(walk string, err error) error
	// InitialHistoryVerified records a completed walk (the history is held
	// and verified by this node); it clears the walk's degraded marker.
	InitialHistoryVerified(walk string)
}

// nativeHistoryNotHeld reports a storage read that found no record.
func nativeHistoryNotHeld(err error) bool {
	return errors.Is(err, storage.ErrKeyNotFound) || errors.Is(err, storage.ErrPersisterNotFoundForEpoch) ||
		storage.IsNotFoundInStorageErr(err)
}

// NativeHistoryNotHeld is nativeHistoryNotHeld for the original factory.
func NativeHistoryNotHeld(err error) bool { return nativeHistoryNotHeld(err) }

// initialHistoryUnavailable is the node-local fault of a walk read this node
// does not hold.
func initialHistoryUnavailable() error {
	return errors.Join(vm.DRWAConfigFault("INITIAL native history not held"), ErrFinalityImport, ErrInitialHistoryUnavailable)
}

// InitialHistoryUnavailableFault is initialHistoryUnavailable for the original
// factory's INITIAL cursor reads.
func InitialHistoryUnavailableFault() error { return initialHistoryUnavailable() }

func (f *FinalityImport) initialHistoryPolicy(walk string, err error) error {
	policy, ok := f.args.Source.(InitialHistoryAvailabilityPolicy)
	if !ok {
		return err
	}
	if err == nil {
		policy.InitialHistoryVerified(walk)
		return nil
	}
	return policy.InitialHistoryUnavailable(walk, err)
}
