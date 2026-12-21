package drwa

import (
	"github.com/multiversx/mx-chain-go/vm"
	logger "github.com/multiversx/mx-chain-logger-go"
)

var nativeWorkLog = logger.GetOrCreate("process/drwa")

// nativeWorkPending is the only producer of vm.ErrDRWANativeWorkPending in this
// package: a resumable progress cursor of this node has not yet reached its
// target. The cause is kept for errors.Is (ErrInitialHistoryIncomplete for the
// composite deferral). Never use it for a deterministic check or a fault.
func nativeWorkPending(cause error) error {
	return vm.DRWAWorkPending(cause)
}

// NativeWorkPending is nativeWorkPending for the original factory's resumable
// INITIAL cursor and selected-meta replay.
func NativeWorkPending(cause error) error {
	return nativeWorkPending(cause)
}
