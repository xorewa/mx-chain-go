package drwa

import (
	"bytes"
	"errors"
	"testing"

	"github.com/multiversx/mx-chain-go/vm"
	"github.com/stretchr/testify/require"
)

// N-2 follow-up, task 3: a faithful harness of the V3 failure path for the
// INITIAL plane's owner. headersExecutor.process -> ProcessBlockProposal fails
// -> finishBlockFailure/restoreBlockAccounts -> revertCurrentBlockParts ->
// endDRWAFinalityImport(false) (FinalityImport.EndBlock(false)) -> the same
// header is processed again (handleProcessError). The lagging cursor's
// progress survives every revert; the attempts complete and the plane and the
// active profile then have the canonical outcome of a node without lag.
func TestQualClaudeN2LaggingCursorRetriedAcrossBlockFailureCompletes(t *testing.T) {
	canonical := func(x *initialShardHistoryFixture) *claudePlaneTailSource {
		require.NoError(t, x.local.EnforceDRWANetworkPlaneHead())
		source := &claudePlaneTailSource{initialShardProfileHoldSource: &initialShardProfileHoldSource{
			initialShardHistoryFixtureSource: x.source, localBinding: x.binding.clone(), previous: bytes.Clone(x.previous)}}
		x.f.args.Source = source
		return source
	}
	holder := func(x *initialShardHistoryFixture) HolderAppliedPlaneBinding {
		return HolderAppliedPlaneBinding{Token: []byte("SYNTHETIC/entry-296/C1-token"),
			Shard: x.binding.Shard, Predecessor: bytes.Clone(x.binding.Predecessor),
			PredecessorRoot: bytes.Clone(x.binding.Root), NetworkDomain: bytes.Clone(x.binding.Domain)}
	}

	// A node without lag: the canonical outcome in one attempt.
	reference := newInitialShardHistoryFixture(t, true)
	referenceSource := canonical(reference)
	require.NoError(t, reference.f.VerifyNativeShardInitialPlane(reference.ctx, holder(reference)))
	expected, err := reference.f.NativeInitialActiveProfileReader(referenceSource)(reference.ctx)
	require.NoError(t, err)

	// A lagging node: one invocation fits about one retained record.
	x := newInitialShardHistoryFixture(t, true)
	source := canonical(x)
	// Lane J2: the stop latch of the retention owner is observed, never set.
	latch := &j2StopLatchSource{claudePlaneTailSource: source}
	x.f.args.Source = latch
	exec := claudeExecutingRaw(t, x)
	largest := 0
	for _, hash := range [][]byte{x.tip, x.origin, x.legacy, x.binding.GenesisHash} {
		largest = max(largest, len(x.source.raw[string(hash)]))
	}
	size := len(x.tip)
	x.f.args.RecipientEvidenceBytes = len(exec) + size + len(x.source.raw[string(x.origin)]) +
		size + len(x.source.raw[string(x.tip)]) + size + largest + 1

	retry := func(t *testing.T, attemptOnce func() error) int {
		t.Helper()
		pending := 0
		for attempt := 0; attempt < 16; attempt++ {
			err := attemptOnce()
			if err == nil {
				return pending
			}
			// Block-failing, never public, retried, never latched.
			require.ErrorIs(t, err, vm.ErrDRWANativeWorkPending, "attempt %d", attempt)
			require.ErrorIs(t, err, vm.ErrDRWAExecution)
			require.ErrorIs(t, err, ErrInitialHistoryIncomplete)
			// The class the System VM latch never retains (vm
			// retainDRWAExecutionError) and the policy point never stops on.
			require.Equal(t, vm.DRWAPending, vm.ClassOfDRWAError(err))
			require.Empty(t, latch.stops, "stop latch never set")
			require.Empty(t, latch.degraded, "no degraded marker")
			pending++
			// The V3 failure path of this block attempt, then the same header.
			x.clock.End(x.ctx)
			x.f.EndBlock(false)
			require.NoError(t, x.f.BeginBlock(x.header, x.hash))
			x.ctx, err = x.clock.Begin(x.header)
			require.NoError(t, err)
		}
		require.Fail(t, "the lagging cursor never completed")
		return pending
	}
	pending := retry(t, func() error { return x.f.VerifyNativeShardInitialPlane(x.ctx, holder(x)) })
	// Lane J2, old -> new (R-6, approved bound change): was
	// GreaterOrEqual(pending, 2). The lag was produced by shrinking the byte
	// budget so one invocation fits one record; per-step metering under the
	// per-type bound gives every step its own allowance, so this history now
	// completes in one attempt. A node lagging by steps is pending and
	// retried across block failures, never latched:
	// TestQualClaudeJ2LaggingShardWalkRetriedAcrossBlockFailureNeverLatched.
	require.Zero(t, pending, "per-step metering: caught up in one attempt")
	read := x.f.NativeInitialActiveProfileReader(latch)
	var digest [32]byte
	retry(t, func() error {
		var e error
		digest, e = read(x.ctx)
		return e
	})
	require.Equal(t, expected, digest, "the lagging node reaches the canonical outcome")
	require.Empty(t, latch.stops, "stop latch never set")
	require.Empty(t, latch.degraded)
}

// j2StopLatchSource records the retention owner's stop and degraded paths.
type j2StopLatchSource struct {
	*claudePlaneTailSource
	stops    []string
	degraded []error
}

func (s *j2StopLatchSource) RequestDRWANodeStop(cause string, _ error) {
	s.stops = append(s.stops, cause)
}

func (s *j2StopLatchSource) InitialHistoryUnavailable(_ string, err error) error {
	if errors.Is(err, ErrInitialHistoryUnavailable) || errors.Is(err, ErrInitialHistoryCorrupt) ||
		errors.Is(err, ErrInitialCheckpointCorrupt) {
		s.degraded = append(s.degraded, err)
	}
	return err
}

func (s *j2StopLatchSource) InitialHistoryVerified(string) {}
