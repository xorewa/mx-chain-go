package drwa

import "fmt"

// This meters work, not admissible history depth. A later call continues from
// the durable cursor with the same bounded allowance.
const NativeInitialHistoryStepsPerInvocation = 8

// ErrInitialHistoryIncomplete is a fail-closed, retryable progress result.
// It never grants INITIAL authority before the complete authenticated walk.
var ErrInitialHistoryIncomplete = fmt.Errorf("%w: authenticated INITIAL history walk incomplete", ErrFinalityImport)

// NativeInitialCompositeProgress lets the classified source retain completed
// prerequisites while one joined INITIAL verification advances across calls.
// Only an incomplete traversal retains those non-authoritative checkpoints.
type NativeInitialCompositeProgress interface {
	BeginNativeInitialComposite(NativeInitialPlaneBinding) error
	EndNativeInitialComposite(incomplete bool)
}
