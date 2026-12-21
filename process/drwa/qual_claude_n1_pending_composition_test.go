package drwa

import (
	"errors"
	"fmt"
	"testing"

	"github.com/multiversx/mx-chain-go/vm"
	"github.com/stretchr/testify/require"
)

// The N-2 "pending native work" sentinel and the N-1 node-local refusal rule
// compose: pending is never a node-local fault (it never stops the node), and
// every N-1 mapping keeps it block-failing and never public.
func TestQualClaudeN1PendingWorkComposesWithNodeLocalRefusal(t *testing.T) {
	pending := fmt.Errorf("%w: %w", vm.ErrDRWANativeWorkPending, ErrInitialHistoryIncomplete)
	require.ErrorIs(t, pending, vm.ErrDRWAExecution, "pending still fails the block")
	require.False(t, nodeLocalFault(pending), "pending is never a stop")
	require.True(t, nodeLocalFault(vm.ErrDRWAExecution), "a genuine fault still stops")
	require.True(t, nodeLocalFault(errors.Join(errHolderRouteForTest, vm.ErrDRWAValidatorSetUnavailable)))

	kept := keepNodeLocalFault(pending, errDirectHolderRoute)
	require.Same(t, pending, kept, "a refusal site keeps pending, never the public refusal")
	require.False(t, errors.Is(kept, errDirectHolderRoute))
	require.Same(t, pending, vm.DRWAMarkNodeLocal(pending), "the node-local propagator (was stopNodeLocal) keeps pending")

	outcome := holderDecisionOutcome(pending)
	require.Same(t, pending, outcome)
	require.False(t, errors.Is(outcome, vm.ErrDRWADirectHolderRefused), "never the public holder-decision refusal")

	// A content refusal is still public, and a genuine fault still stops.
	require.Equal(t, errDirectHolderRoute, keepNodeLocalFault(ErrFinalityImport, errDirectHolderRoute))
	require.ErrorIs(t, keepNodeLocalFault(vm.ErrDRWAValidatorSetUnavailable, errDirectHolderRoute), vm.ErrDRWAExecution)
	require.ErrorIs(t, holderDecisionOutcome(ErrHolderDecisionAdmission), vm.ErrDRWADirectHolderRefused)
}

var errHolderRouteForTest = errors.New("test-only route refusal")
